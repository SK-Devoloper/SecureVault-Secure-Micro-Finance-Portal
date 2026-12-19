
from flask import (
    Flask,
    request,
    session,
    redirect,
    url_for,
    render_template,
    abort
)

from datetime import timedelta
from functools import wraps

from auth import login_user, get_user_role
from audit import log_event, get_audit_logs
from network_monitor import monitor_network


# --------------------------------------------------
# APPLICATION CONFIGURATION
# --------------------------------------------------

app = Flask(__name__)

# Replace privately with a long, random secret.
# Never share or publish it.
app.secret_key = "CHANGE-THIS-TO-A-LONG-RANDOM-SECRET"

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False,  # Local HTTP testing only
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=15)
)


# --------------------------------------------------
# TEMPLATE HELPERS
# --------------------------------------------------

@app.context_processor
def inject_template_helpers():
    return {
        "get_user_role": get_user_role
    }


# --------------------------------------------------
# ROLE PERMISSIONS
# --------------------------------------------------

ROLE_PAGES = {
    "admin": [
        "User Management",
        "System Management",
        "Security Monitoring",
        "View Audit Records"
    ],
    "loan_officer": [
        "View Loan Applications",
        "Manage Loan Applications"
    ],
    "auditor": [
        "View Audit Records",
        "Review Security Reports"
    ],
    "customer": [
        "View Personal Loan Information"
    ]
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

                log_event(
                    username,
                    "ACCESS_DENIED",
                    f"Attempted to access restricted page: {request.path}"
                )

                abort(403)

            return function(*args, **kwargs)

        return wrapper

    return decorator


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

    pages = ROLE_PAGES.get(role, [])
    role_endpoint = ROLE_ROUTES.get(role)

    if not role_endpoint:
        abort(403)

    return render_template(
        "dashboard.html",
        username=username,
        role=role,
        pages=pages,
        role_url=url_for(role_endpoint)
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
        panel_name="Admin"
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
        panel_name="Loan Officer"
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
        panel_name="Auditor"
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
        panel_name="Customer"
    )


# --------------------------------------------------
# AUDIT RECORDS
# --------------------------------------------------

@app.route("/audit-logs")
@role_required("admin", "auditor")
def audit_logs_page():

    logs = get_audit_logs()

    return render_template(
        "audit_logs.html",
        logs=logs
    )


# --------------------------------------------------
# NETWORK SECURITY MONITOR
# --------------------------------------------------

@app.route("/network-monitor")
@role_required("admin", "auditor")
def network_monitor_page():

    try:
        result = monitor_network()

    except Exception:
        app.logger.exception("Network monitoring failed.")

        return "Network monitoring is temporarily unavailable.", 500

    return render_template(
        "network_monitor.html",
        total=result["total_connections"],
        statuses=result["status_counts"],
        alert=result["alert"]
    )


# --------------------------------------------------
# LOGOUT
# --------------------------------------------------

@app.route("/logout", methods=["POST"])
def logout():

    username = session.get("username")

    if username:
        log_event(
            username,
            "LOGOUT",
            "User logged out."
        )

    session.clear()

    return redirect(url_for("home"))


# --------------------------------------------------
# ERROR HANDLERS
# --------------------------------------------------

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

    # Local development only.
    # Do not deploy with debug=True.
    app.run(debug=True)
