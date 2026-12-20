
from flask import (
    Flask,
    request,
    session,
    redirect,
    url_for,
    render_template,
    abort,
    flash
)

import hmac
import secrets
from datetime import timedelta
from functools import wraps

from auth import (
    create_user_account,
    get_user_role,
    login_user,
    reset_user_mfa,
    reset_user_password,
)
from audit import (
    count_audit_logs,
    get_audit_logs,
    list_audit_events,
    log_event,
    verify_audit_chain,
)
from config import load_config
from database import initialize_database
from encryption import key_status
from signatures import signing_key_status
from network_monitor import monitor_network
from services import (
    create_loan_application,
    dashboard_counts,
    decide_loan_application,
    get_customer_profile,
    get_loan_application,
    get_user,
    list_loan_applications,
    list_users,
    set_user_active,
    unlock_user,
    upsert_customer_profile,
)


# --------------------------------------------------
# APPLICATION CONFIGURATION
# --------------------------------------------------

app = Flask(__name__)
settings = load_config()

# The secret is loaded from SECUREVAULT_SECRET_KEY or a local .env file.
# It is never hard-coded in source code.
app.secret_key = settings.secret_key
app.config.update(
    DEBUG=settings.debug,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    # Set SECUREVAULT_COOKIE_SECURE=true when serving through HTTPS.
    SESSION_COOKIE_SECURE=settings.cookie_secure,
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=15),
)

if settings.secret_is_ephemeral:
    app.logger.warning(
        "SECUREVAULT_SECRET_KEY is not set; using a temporary development "
        "secret. Existing sessions will end when the app restarts."
    )


# --------------------------------------------------
# TEMPLATE HELPERS
# --------------------------------------------------

def _csrf_token():
    """Return the per-session CSRF token, creating it when needed."""

    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


@app.context_processor
def inject_template_helpers():
    return {
        "get_user_role": get_user_role,
        "csrf_token": _csrf_token,
    }


@app.before_request
def validate_csrf_token():
    """Reject state-changing requests without the session CSRF token."""

    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        expected = session.get("_csrf_token", "")
        supplied = request.form.get("csrf_token", "")
        if not expected or not supplied or not hmac.compare_digest(
            expected, supplied
        ):
            abort(400, description="Invalid or missing CSRF token.")


@app.after_request
def add_security_headers(response):
    """Add browser security headers to every response."""

    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        "style-src 'self' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "script-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'; "
        "form-action 'self'",
    )
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    response.headers.setdefault(
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=()",
    )
    if request.is_secure or settings.cookie_secure:
        response.headers.setdefault(
            "Strict-Transport-Security",
            "max-age=31536000; includeSubDomains",
        )
    if not request.path.startswith("/static/"):
        response.headers.setdefault(
            "Cache-Control", "no-store, max-age=0"
        )
    return response


# --------------------------------------------------
# ROLE PERMISSIONS
# --------------------------------------------------

ROLE_PAGES = {
    "admin": [
        ("admin_users_page", "User Management", "Create, disable, unlock, and reset accounts."),
        ("admin_system_page", "System Management", "Review system counts and security configuration."),
        ("network_monitor_page", "Security Monitoring", "Review network and endpoint indicators."),
        ("audit_logs_page", "View Audit Records", "Review the tamper-evident audit trail."),
    ],
    "loan_officer": [
        ("loan_officer_applications_page", "Loan Applications", "Review customer applications and record decisions."),
    ],
    "auditor": [
        ("auditor_applications_page", "Loan Decision Records", "Read-only review of applications and decisions."),
        ("audit_logs_page", "View Audit Records", "Filter records and verify the audit chain."),
        ("network_monitor_page", "Network Monitor", "Review network and endpoint indicators."),
    ],
    "customer": [
        ("customer_profile_page", "My Customer Record", "Maintain your encrypted personal record."),
        ("customer_loans_page", "My Loan Applications", "Submit and track your own applications."),
    ],
}

ROLE_ROUTES = {
    "admin": "admin_page",
    "loan_officer": "loan_officer_page",
    "auditor": "auditor_page",
    "customer": "customer_page"
}


# --------------------------------------------------
# ROLE-BASED ACCESS CONTROL
# --------------------------------------------------

def role_required(*allowed_roles):

    def decorator(function):

        @wraps(function)
        def wrapper(*args, **kwargs):

            username = session.get("username")

            if not username:
                return redirect(url_for("home"))

            role = get_user_role(username)

            if role not in allowed_roles:
                try:
                    log_event(
                        username,
                        "ACCESS_DENIED",
                        f"Attempted to access restricted page: {request.path}",
                    )
                except Exception:
                    app.logger.exception("Could not record access-denied event.")
                abort(403)

            return function(*args, **kwargs)

        return wrapper

    return decorator


def current_user():
    username = session.get("username")
    return get_user(username) if username else None


def _positive_int(value, field, minimum, maximum):
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{field} must be a whole number.")
    if not minimum <= number <= maximum:
        raise ValueError(f"{field} must be between {minimum} and {maximum}.")
    return number


# --------------------------------------------------
# LOGIN
# --------------------------------------------------

@app.route("/", methods=["GET", "POST"])
def home():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        otp = request.form.get("otp", "").strip()

        if login_user(username, password, otp):

            session.clear()
            session.permanent = True
            session["username"] = username

            return redirect(url_for("dashboard"))

        return render_template(
            "login.html",
            message="Invalid login details or MFA code."
        )

    if session.get("username"):
        return redirect(url_for("dashboard"))

    return render_template(
        "login.html",
        message=""
    )


# --------------------------------------------------
# MAIN DASHBOARD
# --------------------------------------------------

@app.route("/dashboard")
def dashboard():

    username = session.get("username")

    if not username:
        return redirect(url_for("home"))

    role = get_user_role(username)

    if not role:
        session.clear()
        return redirect(url_for("home"))

    pages = [
        {"label": label, "description": description, "url": url_for(endpoint)}
        for endpoint, label, description in ROLE_PAGES.get(role, [])
    ]
    role_endpoint = ROLE_ROUTES.get(role)
    if not role_endpoint:
        abort(403)
    return render_template(
        "dashboard.html",
        username=username,
        role=role,
        pages=pages,
        role_url=url_for(role_endpoint),
        counts=dashboard_counts(),
    )


# --------------------------------------------------
# ADMIN PANEL
# --------------------------------------------------

@app.route("/admin")
@role_required("admin")
def admin_page():

    return render_template(
        "panel.html",
        page_title="Administrator Panel",
        heading="System Administration",
        description="Administrator workspace and system management.",
        panel_name="Admin",
        counts=dashboard_counts()
    )


# --------------------------------------------------
# LOAN OFFICER PANEL
# --------------------------------------------------

@app.route("/loan-officer")
@role_required("loan_officer")
def loan_officer_page():

    return render_template(
        "panel.html",
        page_title="Loan Officer Panel",
        heading="Loan Officer Workspace",
        description="Loan management and application review workspace.",
        panel_name="Loan Officer",
        counts=dashboard_counts()
    )


# --------------------------------------------------
# AUDITOR PANEL
# --------------------------------------------------

@app.route("/auditor")
@role_required("auditor")
def auditor_page():

    return render_template(
        "panel.html",
        page_title="Auditor Panel",
        heading="Auditor Workspace",
        description="Security reports and audit monitoring.",
        panel_name="Auditor",
        counts=dashboard_counts()
    )


# --------------------------------------------------
# CUSTOMER PANEL
# --------------------------------------------------

@app.route("/customer")
@role_required("customer")
def customer_page():

    return render_template(
        "panel.html",
        page_title="Customer Panel",
        heading="Customer Workspace",
        description="Your personal micro-finance account area.",
        panel_name="Customer",
        counts=dashboard_counts()
    )


# --------------------------------------------------
# AUDIT RECORDS
# --------------------------------------------------

@app.route("/audit-logs")
@role_required("admin", "auditor")
def audit_logs_page():
    username_filter = request.args.get("username", "").strip()[:50]
    event_filter = request.args.get("event", "").strip()[:80]
    try:
        page = max(1, int(request.args.get("page", "1")))
    except ValueError:
        page = 1
    per_page = 25
    total = count_audit_logs(username_filter or None, event_filter or None)
    logs = get_audit_logs(
        limit=per_page,
        offset=(page - 1) * per_page,
        username=username_filter or None,
        event=event_filter or None,
    )
    return render_template(
        "audit_logs.html",
        logs=logs,
        page=page,
        total=total,
        per_page=per_page,
        username_filter=username_filter,
        event_filter=event_filter,
        events=list_audit_events(),
        chain=verify_audit_chain(),
    )


# --------------------------------------------------
# NETWORK SECURITY MONITOR
# --------------------------------------------------

@app.route("/network-monitor")
@role_required("admin", "auditor")
def network_monitor_page():

    try:
        result = monitor_network(actor=session.get("username", "SYSTEM"))

    except Exception:
        app.logger.exception("Network monitoring failed.")

        return "Network monitoring is temporarily unavailable.", 500

    return render_template(
        "network_monitor.html",
        total=result["total_connections"],
        statuses=result["status_counts"],
        alert=result["alert"],
        result=result,
    )


# --------------------------------------------------
# CUSTOMER RECORD AND LOAN WORKFLOW
# --------------------------------------------------

@app.route("/customer/profile", methods=["GET", "POST"])
@role_required("customer")
def customer_profile_page():
    user = current_user()
    profile = get_customer_profile(user["id"], decrypt_sensitive=True)
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip()
        sensitive = {
            "phone": request.form.get("phone", "").strip(),
            "national_id": request.form.get("national_id", "").strip(),
            "monthly_income_pkr": request.form.get("monthly_income_pkr", "").strip(),
            "address": request.form.get("address", "").strip(),
            "repayment_history": request.form.get("repayment_history", "").strip(),
        }
        if not full_name or "@" not in email:
            flash("Enter your full name and a valid email address.", "error")
        elif not sensitive["national_id"] or not sensitive["monthly_income_pkr"]:
            flash("National ID and monthly income are required.", "error")
        else:
            try:
                sensitive["monthly_income_pkr"] = _positive_int(
                    sensitive["monthly_income_pkr"], "Monthly income", 0, 100000000
                )
            except ValueError as exc:
                flash(str(exc), "error")
            else:
                upsert_customer_profile(user["id"], full_name, email, sensitive)
                log_event(user["username"], "CUSTOMER_RECORD_UPDATED",
                          "Customer updated their encrypted profile record.")
                flash("Customer record saved securely.", "success")
                return redirect(url_for("customer_profile_page"))
        profile = {"full_name": full_name, "email": email, **sensitive}
    return render_template("customer_profile.html", profile=profile or {})


@app.route("/customer/loans")
@role_required("customer")
def customer_loans_page():
    user = current_user()
    loans = list_loan_applications(customer_user_id=user["id"])
    return render_template(
        "loan_applications.html", loans=loans, mode="customer",
        title="My Loan Applications",
    )


@app.route("/customer/loans/new", methods=["GET", "POST"])
@role_required("customer")
def customer_new_loan_page():
    user = current_user()
    if not get_customer_profile(user["id"]):
        flash("Complete your customer record before applying for a loan.", "error")
        return redirect(url_for("customer_profile_page"))
    if request.method == "POST":
        try:
            amount = _positive_int(request.form.get("amount_pkr"), "Loan amount", 1000, 5000000)
            term = _positive_int(request.form.get("term_months"), "Term", 1, 60)
            purpose = request.form.get("purpose", "").strip()
            if len(purpose) < 5:
                raise ValueError("Describe the loan purpose in at least 5 characters.")
        except ValueError as exc:
            flash(str(exc), "error")
        else:
            loan_id = create_loan_application(user["id"], amount, purpose, term)
            log_event(user["username"], "LOAN_APPLICATION_SUBMITTED",
                      f"Loan application {loan_id} submitted for PKR {amount}.")
            flash("Loan application submitted.", "success")
            return redirect(url_for("customer_loan_detail_page", loan_id=loan_id))
    return render_template("loan_application_form.html")


@app.route("/customer/loans/<int:loan_id>")
@role_required("customer")
def customer_loan_detail_page(loan_id):
    user = current_user()
    loan = get_loan_application(loan_id)
    if loan is None:
        abort(404)
    if loan["customer_user_id"] != user["id"]:
        log_event(user["username"], "ACCESS_DENIED",
                  f"Attempted to access another customer's loan {loan_id}.")
        abort(403)
    log_event(user["username"], "CUSTOMER_RECORD_ACCESSED",
              f"Customer viewed own loan application {loan_id}.")
    return render_template(
        "loan_application_detail.html", loan=loan, profile=None, mode="customer"
    )


@app.route("/loan-officer/applications")
@role_required("loan_officer")
def loan_officer_applications_page():
    status = request.args.get("status", "").strip()
    if status not in {"", "pending", "approved", "rejected"}:
        status = ""
    loans = list_loan_applications(status=status or None)
    return render_template(
        "loan_applications.html", loans=loans, mode="loan_officer",
        title="Loan Applications", status=status,
    )


@app.route("/loan-officer/applications/<int:loan_id>", methods=["GET", "POST"])
@role_required("loan_officer")
def loan_officer_application_detail_page(loan_id):
    user = current_user()
    loan = get_loan_application(loan_id)
    if loan is None:
        abort(404)
    if request.method == "POST":
        decision = request.form.get("decision", "")
        reason = request.form.get("decision_reason", "").strip()
        if decision not in {"approved", "rejected"} or len(reason) < 5:
            flash("Choose a decision and provide a reason.", "error")
        elif decide_loan_application(loan_id, user["id"], decision, reason):
            log_event(user["username"], "LOAN_DECISION_RECORDED",
                      f"Loan application {loan_id} was {decision}.")
            flash(f"Application {decision}.", "success")
            return redirect(url_for("loan_officer_application_detail_page", loan_id=loan_id))
        else:
            flash("This application has already been decided.", "error")
        loan = get_loan_application(loan_id)
    profile = get_customer_profile(loan["customer_user_id"], decrypt_sensitive=True)
    log_event(user["username"], "CUSTOMER_RECORD_ACCESSED",
              f"Loan officer viewed customer record for loan {loan_id}.")
    return render_template(
        "loan_application_detail.html", loan=loan, profile=profile,
        mode="loan_officer",
    )


@app.route("/auditor/applications")
@role_required("auditor")
def auditor_applications_page():
    status = request.args.get("status", "").strip()
    if status not in {"", "pending", "approved", "rejected"}:
        status = ""
    loans = list_loan_applications(status=status or None)
    return render_template(
        "loan_applications.html", loans=loans, mode="auditor",
        title="Loan Decision Records", status=status,
    )


@app.route("/auditor/applications/<int:loan_id>")
@role_required("auditor")
def auditor_application_detail_page(loan_id):
    user = current_user()
    loan = get_loan_application(loan_id)
    if loan is None:
        abort(404)
    # Auditors verify decisions and integrity without decrypting sensitive
    # customer fields: confidentiality and auditability are both preserved.
    log_event(user["username"], "AUDITOR_RECORD_ACCESSED",
              f"Auditor viewed loan decision record {loan_id}.")
    return render_template(
        "loan_application_detail.html", loan=loan, profile=None, mode="auditor"
    )


# --------------------------------------------------
# ADMIN USER AND SYSTEM MANAGEMENT
# --------------------------------------------------

@app.route("/admin/users")
@role_required("admin")
def admin_users_page():
    return render_template("admin_users.html", users=list_users())


@app.route("/admin/users/new", methods=["GET", "POST"])
@role_required("admin")
def admin_new_user_page():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "customer")
        try:
            mfa_secret = create_user_account(username, password, role)
        except ValueError as exc:
            flash(str(exc), "error")
        else:
            log_event(session["username"], "ADMIN_USER_CREATED",
                      f"Admin created account {username} with role {role}.")
            return render_template(
                "admin_user_created.html", username=username, role=role,
                mfa_secret=mfa_secret,
            )
    return render_template("admin_user_form.html")


@app.route("/admin/users/<username>/<action>", methods=["POST"])
@role_required("admin")
def admin_user_action(username, action):
    actor = session["username"]
    target = get_user(username)
    if target is None:
        abort(404)
    if action == "toggle-active":
        if username == actor:
            flash("You cannot disable your own admin account.", "error")
        elif target["role"] == "admin" and target["is_active"]:
            active_admins = [u for u in list_users() if u["role"] == "admin" and u["is_active"]]
            if len(active_admins) <= 1:
                flash("The last active admin cannot be disabled.", "error")
            else:
                set_user_active(username, False)
                log_event(actor, "ADMIN_USER_DISABLED", f"Disabled account {username}.")
                flash("Account disabled.", "success")
        else:
            new_state = not bool(target["is_active"])
            set_user_active(username, new_state)
            log_event(actor, "ADMIN_USER_ENABLED" if new_state else "ADMIN_USER_DISABLED",
                      f"{'Enabled' if new_state else 'Disabled'} account {username}.")
            flash("Account updated.", "success")
    elif action == "unlock":
        unlock_user(username)
        log_event(actor, "ADMIN_USER_UNLOCKED", f"Unlocked account {username}.")
        flash("Account unlocked.", "success")
    elif action == "reset-password":
        try:
            reset_user_password(username, request.form.get("new_password", ""))
        except ValueError as exc:
            flash(str(exc), "error")
        else:
            log_event(actor, "ADMIN_PASSWORD_RESET", f"Reset password for {username}.")
            flash("Password reset. Share it through a trusted channel only.", "success")
    elif action == "reset-mfa":
        mfa_secret = reset_user_mfa(username)
        log_event(actor, "ADMIN_MFA_RESET", f"Reset MFA for {username}.")
        return render_template(
            "admin_user_created.html", username=username, role=target["role"],
            mfa_secret=mfa_secret,
        )
    else:
        abort(404)
    return redirect(url_for("admin_users_page"))


@app.route("/admin/system")
@role_required("admin")
def admin_system_page():
    return render_template(
        "admin_system.html",
        counts=dashboard_counts(),
        chain=verify_audit_chain(),
        key_status=key_status(),
        signing_key_status=signing_key_status(),
        debug=settings.debug,
        cookie_secure=settings.cookie_secure,
        https_configured=bool(settings.ssl_cert_file and settings.ssl_key_file),
    )



# --------------------------------------------------
# LOGOUT
# --------------------------------------------------

@app.route("/logout", methods=["POST"])
def logout():

    username = session.get("username")
    try:
        if username:
            log_event(username, "LOGOUT", "User logged out.")
    except Exception:
        app.logger.exception("Could not record logout event.")
    finally:
        session.clear()

    return redirect(url_for("home"))


# --------------------------------------------------
# ERROR HANDLERS
# --------------------------------------------------

@app.errorhandler(400)
def bad_request(error):
    return render_template(
        "error.html",
        error_code=400,
        error_title="Bad Request",
        error_message="The request could not be verified. Please try again.",
    ), 400


@app.errorhandler(500)
def internal_error(error):
    app.logger.exception("Unhandled application error.")
    return render_template(
        "error.html",
        error_code=500,
        error_title="Server Error",
        error_message="Something went wrong. Please try again later.",
    ), 500


@app.errorhandler(403)
def forbidden(error):

    return render_template(
        "error.html",
        error_code=403,
        error_title="Access Denied",
        error_message="You do not have permission to access this resource."
    ), 403


@app.errorhandler(404)
def page_not_found(error):

    return render_template(
        "error.html",
        error_code=404,
        error_title="Page Not Found",
        error_message="The requested page could not be found."
    ), 404


# --------------------------------------------------
# RUN APPLICATION
# --------------------------------------------------

if __name__ == "__main__":
    initialize_database()
    ssl_context = None
    if settings.ssl_cert_file and settings.ssl_key_file:
        ssl_context = (settings.ssl_cert_file, settings.ssl_key_file)
    elif settings.ssl_cert_file or settings.ssl_key_file:
        raise RuntimeError(
            "Set both SECUREVAULT_SSL_CERT_FILE and SECUREVAULT_SSL_KEY_FILE."
        )
    app.run(
        host=settings.host,
        port=settings.port,
        debug=settings.debug,
        ssl_context=ssl_context,
    )
