import os
import time
import random
import smtplib
from datetime import timedelta
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

from flask import Flask, request, redirect, url_for, session, render_template, jsonify
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)

UPLOAD_FOLDER = os.path.join(app.root_path, "static", "property_images")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
ALLOWED_EXTENSIONS = {"jpg", "jpeg", "png", "webp"}

app.config["SQLALCHEMY_DATABASE_URI"] = (
    "mssql+pyodbc://@localhost/ICCDatabase"
    "?driver=ODBC+Driver+18+for+SQL+Server"
    "&trusted_connection=yes"
    "&TrustServerCertificate=yes"
)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

# ── IMPORTANT: rotate this to a random secret in production ──
app.secret_key = "Savills$ICC2026"

# ── Gmail OTP config ──────────────────────────────────────────
OTP_SENDER_EMAIL    = "savillsicc@gmail.com"
OTP_SENDER_PASSWORD = "ucef dcam lhpa itxy"   # 16-char Google App Password
OTP_EXPIRY_SECONDS  = 300                      # 5 minutes
# ─────────────────────────────────────────────────────────────

db = SQLAlchemy(app)


# ══════════════════════════ MODELS ═══════════════════════════

class User(db.Model):
    __tablename__ = "Users"

    UserID       = db.Column(db.Integer,     primary_key=True)
    FullName     = db.Column(db.String(100), nullable=False)
    Email        = db.Column(db.String(100), nullable=False, unique=True)
    PasswordHash = db.Column(db.String(255), nullable=False)
    Role         = db.Column(db.String(50),  nullable=False)
    Department   = db.Column(db.String(100))
    CreatedAt    = db.Column(db.DateTime)


class PMCondo(db.Model):
    __tablename__ = "PMCondo"

    PropertyID   = db.Column(db.Integer,     primary_key=True)
    IsMCST       = db.Column(db.Boolean)
    MCSTNumber   = db.Column(db.String(100))
    Team         = db.Column(db.String(100))
    Leader       = db.Column(db.String(100))
    LeaderEmail  = db.Column(db.String(150))
    LeaderMobile = db.Column(db.String(50))
    Condo        = db.Column(db.String(150))
    Cluster      = db.Column(db.String(100))
    Zone         = db.Column(db.String(100))
    BuildingType = db.Column(db.String(100))
    UnitsNumber  = db.Column(db.Integer)
    Address      = db.Column(db.String(255))
    Latitude     = db.Column(db.Float)
    Longitude    = db.Column(db.Float)
    Country      = db.Column(db.String(100))
    BusinessType = db.Column(db.String(100))
    ExistsInP3   = db.Column(db.Boolean)
    ImagePath    = db.Column(db.String(500))
    CreatedAt    = db.Column(db.DateTime)
    UpdatedAt    = db.Column(db.DateTime)

    def to_dict(self):
        return {
            "PropertyID":   self.PropertyID,
            "latitude":     self.Latitude,
            "longitude":    self.Longitude,
            "Zone":         self.Zone,
            "Address":      self.Address,
            "BusinessType": self.BusinessType,
            "Team":         self.Team,
            "Leader":       self.Leader,
            "LeaderEmail":  self.LeaderEmail,
            "LeaderMobile": self.LeaderMobile,
            "Country":      self.Country,
            "Condo":        self.Condo,
            "Cluster":      self.Cluster,
            "BuildingType": self.BuildingType,
            "IsMCST":       1 if self.IsMCST else 0,
            "MCSTNumber":   self.MCSTNumber,
            "UnitsNumber":  self.UnitsNumber,
            "ExistsInP3":   1 if self.ExistsInP3 else 0,
            "ImagePath":    self.ImagePath or "",
        }


class AuditLog(db.Model):
    __tablename__ = "AuditLogs"

    LogID      = db.Column(db.Integer, primary_key=True)
    UserID     = db.Column(db.Integer, db.ForeignKey("Users.UserID"))
    PropertyID = db.Column(db.Integer, db.ForeignKey("PMCondo.PropertyID"))
    ActionType = db.Column(db.String(20),  nullable=False)
    ActionTime = db.Column(db.DateTime,    server_default=db.func.getdate())
    Details    = db.Column(db.String(500))


# ══════════════════════════ HELPERS ══════════════════════════

def tc(value):
    """Title-case a string value, safely handling None."""
    if not value:
        return value
    return str(value).strip().title()


def require_login():
    """Return a 401 JSON error if no session, else None."""
    if "user" not in session:
        return jsonify({"error": "Unauthorized"}), 401
    return None


def current_user():
    """Return the User ORM object for the logged-in session, or None."""
    email = session.get("user")
    if not email:
        return None
    return User.query.filter_by(Email=email).first()


def create_audit_log(action_type, property_id=None, details=None):
    user = current_user()
    audit = AuditLog(
        UserID=user.UserID if user else None,
        PropertyID=property_id,
        ActionType=action_type,
        Details=details,
    )
    db.session.add(audit)
    db.session.commit()


def _apply_property_fields(target, data):
    """Write request data onto a PMCondo instance (shared by ADD and EDIT)."""
    target.IsMCST       = bool(data.get("IsMCST", 0))
    target.MCSTNumber   = data.get("MCSTNumber")
    target.Team         = data.get("Team")
    target.Leader       = tc(data.get("Leader"))
    target.LeaderEmail  = data.get("LeaderEmail")
    target.LeaderMobile = data.get("LeaderMobile")
    target.Condo        = tc(data.get("Condo"))
    target.Cluster      = data.get("Cluster")
    target.Zone         = tc(data.get("Zone"))
    target.BuildingType = tc(data.get("BuildingType"))
    target.UnitsNumber  = data.get("UnitsNumber")
    target.Address      = tc(data.get("Address"))
    target.Latitude     = data.get("latitude")
    target.Longitude    = data.get("longitude")
    target.Country      = tc(data.get("Country"))
    target.BusinessType = data.get("BusinessType")
    target.ExistsInP3   = bool(data.get("ExistsInP3", 0))
    # ImagePath is handled separately via multipart upload


# ══════════════════════════ AUTH ROUTES ══════════════════════

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    remembered_email = request.cookies.get("remembered_email", "")

    if request.method == "POST":
        email        = request.form["email"].strip()
        password     = request.form["password"]
        remember_me  = request.form.get("remember") == "on"

        user = User.query.filter_by(Email=email).first()

        if user and check_password_hash(user.PasswordHash, password):
            session["user"]      = email
            session.permanent    = True
            app.permanent_session_lifetime = (
                timedelta(days=30) if remember_me else timedelta(hours=4)
            )

            create_audit_log(action_type="LOGIN", details=f"User {email} logged in")

            response = redirect(url_for("map_page"))
            if remember_me:
                response.set_cookie(
                    "remembered_email", email,
                    max_age=30 * 24 * 60 * 60,
                    httponly=True, samesite="Lax",
                )
            else:
                response.delete_cookie("remembered_email")
            return response

        error = "Unauthorized Account."
        remembered_email = email

    return render_template("login.html", error=error, remembered_email=remembered_email)


@app.route("/logout")
def logout():
    email = session.get("user")
    if email:
        create_audit_log(action_type="LOGOUT", details=f"User {email} logged out")
    session.pop("user", None)
    return redirect(url_for("login"))


# ══════════════════════════ PAGE ROUTES ══════════════════════

@app.route("/")
def home():
    if "user" not in session:
        return redirect(url_for("login"))
    return redirect(url_for("map_page"))


def _allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


@app.route("/api/properties/<int:property_id>/image", methods=["POST"])
def upload_property_image(property_id):
    err = require_login()
    if err:
        return err

    prop = PMCondo.query.get(property_id)
    if not prop:
        return jsonify({"error": "Property not found"}), 404

    file = request.files.get("image")
    if not file or file.filename == "":
        return jsonify({"error": "No file provided"}), 400
    if not _allowed_file(file.filename):
        return jsonify({"error": "File type not allowed. Use JPG, PNG, or WEBP."}), 400

    # Delete old image if it exists
    if prop.ImagePath:
        old_path = os.path.join(app.root_path, prop.ImagePath.lstrip("/"))
        if os.path.exists(old_path):
            os.remove(old_path)

    ext = file.filename.rsplit(".", 1)[1].lower()
    filename = f"property_{property_id}.{ext}"
    save_path = os.path.join(UPLOAD_FOLDER, filename)
    file.save(save_path)

    prop.ImagePath = f"/static/property_images/{filename}"
    db.session.commit()

    create_audit_log(
        action_type="EDIT",
        property_id=property_id,
        details=f"Image uploaded for property: {prop.Condo or 'Unnamed'}",
    )
    return jsonify({"success": True, "ImagePath": prop.ImagePath}), 200


@app.route("/api/properties/<int:property_id>/image", methods=["DELETE"])
def delete_property_image(property_id):
    err = require_login()
    if err:
        return err

    prop = PMCondo.query.get(property_id)
    if not prop:
        return jsonify({"error": "Property not found"}), 404

    if prop.ImagePath:
        old_path = os.path.join(app.root_path, prop.ImagePath.lstrip("/"))
        if os.path.exists(old_path):
            os.remove(old_path)
        prop.ImagePath = None
        db.session.commit()
        create_audit_log(
            action_type="EDIT",
            property_id=property_id,
            details=f"Image removed for property: {prop.Condo or 'Unnamed'}",
        )

    return jsonify({"success": True}), 200

@app.route("/map")
def map_page():
    if "user" not in session:
        return redirect(url_for("login"))

    user = current_user()
    full_name = user.FullName if user else "Unknown User"
    role      = user.Role     if user else "Unknown"
    return render_template("map.html", logged_in_user=full_name, user_role=role)


# ══════════════════════════ PROPERTY API ═════════════════════

@app.route("/api/properties", methods=["GET"])
def api_properties():
    err = require_login()
    if err:
        return err
    return jsonify([p.to_dict() for p in PMCondo.query.all()])


@app.route("/api/properties", methods=["POST"])
def api_add_property():
    err = require_login()
    if err:
        return err

    data = request.get_json()
    try:
        prop = PMCondo()
        _apply_property_fields(prop, data)
        db.session.add(prop)
        db.session.flush()   # get PropertyID before commit

        create_audit_log(
            action_type="ADD",
            property_id=prop.PropertyID,
            details=f"Added property: {prop.Condo or 'Unnamed'}",
        )
        db.session.commit()
        return jsonify({"message": "Property added successfully", "property": prop.to_dict()}), 201

    except Exception as e:
        db.session.rollback()
        return jsonify({"error": str(e)}), 500


@app.route("/api/properties/<int:property_id>", methods=["PUT"])
def api_update_property(property_id):
    err = require_login()
    if err:
        return err

    data = request.get_json()
    try:
        prop = PMCondo.query.get(property_id)
        if not prop:
            return jsonify({"error": "Property not found"}), 404

        _apply_property_fields(prop, data)
        create_audit_log(
            action_type="EDIT",
            property_id=prop.PropertyID,
            details=f"Edited property: {prop.Condo or 'Unnamed'}",
        )
        db.session.commit()
        return jsonify({"message": "Property updated successfully", "property": prop.to_dict()})

    except Exception as e:
        db.session.rollback()
        return jsonify({"error": str(e)}), 500


@app.route("/api/properties/<int:property_id>", methods=["DELETE"])
def api_delete_property(property_id):
    err = require_login()
    if err:
        return err

    data = request.get_json()
    if not data or data.get("password") != "DelSavills$ICC":
        return jsonify({"error": "Incorrect delete password"}), 403

    try:
        prop = PMCondo.query.get(property_id)
        if not prop:
            return jsonify({"error": "Property not found"}), 404

        create_audit_log(
            action_type="DELETE",
            property_id=prop.PropertyID,
            details=f"Deleted property: {prop.Condo or 'Unnamed'}, MCST: {prop.MCSTNumber or '-'}, Address: {prop.Address or '-'}",
        )
        db.session.delete(prop)
        db.session.commit()
        return jsonify({"message": "Property deleted successfully"})

    except Exception as e:
        db.session.rollback()
        return jsonify({"error": str(e)}), 500


@app.route("/api/meta", methods=["GET"])
def api_meta():
    err = require_login()
    if err:
        return err

    def distinct_nonempty(col):
        return [
            row[0] for row in
            db.session.query(col)
                .filter(col.isnot(None), col != "")
                .distinct().order_by(col).all()
        ]

    return jsonify({
        "buildingTypes": distinct_nonempty(PMCondo.BuildingType),
        "clusters":      distinct_nonempty(PMCondo.Cluster),
    })


# ══════════════════════════ USER API ═════════════════════════

@app.route("/api/users", methods=["GET"])
def get_users():
    err = require_login()
    if err:
        return err

    # Note: PasswordHash is intentionally excluded from the response
    users = User.query.all()
    return jsonify([
        {
            "UserID":     u.UserID,
            "FullName":   u.FullName,
            "Email":      u.Email,
            "Role":       u.Role,
            "Department": u.Department or "",
        }
        for u in users
    ])


@app.route("/api/users", methods=["POST"])
def create_user():
    err = require_login()
    if err:
        return err

    data       = request.get_json()
    full_name  = data.get("fullName",  "").strip()
    email      = data.get("email",     "").strip()
    password   = data.get("password",  "")
    role       = data.get("role",      "User")
    department = data.get("department","").strip()

    if not full_name or not email or not password:
        return jsonify({"success": False, "error": "All fields are required."}), 400

    caller = current_user()
    if caller and caller.Role == "Admin" and role != "User":
        return jsonify({"success": False, "error": "Admins can only create User accounts."}), 403

    if User.query.filter_by(Email=email).first():
        return jsonify({"success": False, "error": "An account with this email already exists."}), 409

    try:
        new_user = User(
            FullName=full_name,
            Email=email,
            PasswordHash=generate_password_hash(password),
            Role=role,
            Department=department or None,
        )
        db.session.add(new_user)
        db.session.commit()
        create_audit_log(
            action_type="ADD",
            details=f"New user created: {full_name} ({email}), Role: {role}, Dept: {department}",
        )
        return jsonify({"success": True}), 201

    except Exception as e:
        db.session.rollback()
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/users/<int:user_id>", methods=["DELETE"])
def delete_user(user_id):
    err = require_login()
    if err:
        return err

    caller = current_user()
    if caller and caller.UserID == user_id:
        return jsonify({"error": "You cannot delete your own account."}), 400

    try:
        user = User.query.get(user_id)
        if not user:
            return jsonify({"error": "User not found"}), 404

        if caller and caller.Role == "Admin" and user.Role in ("Developer", "Admin"):
            return jsonify({"error": "Admins cannot remove Developer or Admin accounts."}), 403

        name, email, role = user.FullName, user.Email, user.Role
        db.session.delete(user)
        db.session.commit()
        create_audit_log(
            action_type="DELETE",
            details=f"User removed: {name} ({email}), Role: {role}",
        )
        return jsonify({"success": True})

    except Exception as e:
        db.session.rollback()
        return jsonify({"error": str(e)}), 500


@app.route("/api/updateRoles", methods=["POST"])
def update_roles():
    err = require_login()
    if err:
        return jsonify({"success": False, "message": "Unauthorized"}), 401

    try:
        data    = request.get_json()
        updates = data.get("updates", [])
        caller  = current_user()

        # Admins are not permitted to change any roles
        if caller and caller.Role == "Admin":
            return jsonify({"success": False, "message": "Admins cannot change roles."}), 403

        for update in updates:
            user = User.query.filter_by(Email=update["email"]).first()
            if not user:
                continue
            old_role   = user.Role
            user.Role  = update["newRole"]
            db.session.commit()
            create_audit_log(
                action_type="EDIT",
                details=f"Role changed for {user.FullName} ({user.Email}): {old_role} → {update['newRole']}",
            )

        return jsonify({"success": True})

    except Exception as e:
        db.session.rollback()
        return jsonify({"success": False, "message": str(e)}), 500


# ══════════════════════════ OTP API ══════════════════════════

@app.route("/api/send_otp", methods=["POST"])
def send_otp():
    err = require_login()
    if err:
        return err

    data      = request.get_json()
    email     = (data.get("email")    or "").strip()
    full_name = (data.get("fullName") or "Guest").strip()

    if not email:
        return jsonify({"success": False, "error": "Email is required."}), 400

    if User.query.filter_by(Email=email).first():
        return jsonify({"success": False, "error": "An account with this email already exists."}), 409

    otp_code = str(random.randint(100_000, 999_999))
    session["otp_data"] = {
        "code":    otp_code,
        "email":   email,
        "expires": time.time() + OTP_EXPIRY_SECONDS,
    }

    html_body = f"""<!DOCTYPE html>
<html>
<body style="margin:0;padding:0;background-color:#f4f4f4;font-family:Arial,sans-serif;">
  <table width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#f4f4f4;padding:32px 0;">
    <tr><td align="center">
      <table width="480" cellpadding="0" cellspacing="0" border="0"
             style="background-color:#181d2e;border-radius:12px;overflow:hidden;max-width:480px;width:100%;">
        <tr><td align="center" style="padding:28px 32px 16px;border-bottom:1px solid #2a3050;">
          <div style="font-size:22px;font-weight:700;color:#FEFFC4;margin-bottom:4px;">Savills ICC</div>
          <div style="font-size:13px;color:#799EFF;">Integrated Command Centre</div>
        </td></tr>
        <tr><td style="padding:28px 32px 8px;">
          <p style="margin:0 0 8px;font-size:15px;color:#e8eaf6;">Hi <strong style="color:#ffffff;">{full_name}</strong>,</p>
          <p style="margin:0 0 24px;font-size:14px;color:#a2bbfa;">Your one-time password to verify your account:</p>
        </td></tr>
        <tr><td align="center" style="padding:0 32px 24px;">
          <table width="100%" cellpadding="0" cellspacing="0" border="0">
            <tr><td align="center"
                    style="background-color:#111520;border-radius:10px;border:1px solid #2a3a6a;padding:20px;">
              <span style="font-size:38px;font-weight:700;letter-spacing:10px;color:#FFDE63;
                           font-family:'Courier New',monospace;">{otp_code}</span>
            </td></tr>
          </table>
        </td></tr>
        <tr><td align="center" style="padding:0 32px 28px;">
          <p style="margin:0;font-size:12px;color:#5a7ab5;">
            This code expires in <strong style="color:#799EFF;">5 minutes</strong>.
            Do not share it with anyone.
          </p>
        </td></tr>
        <tr><td align="center" style="background-color:#111520;padding:14px 32px;border-top:1px solid #2a3050;">
          <p style="margin:0;font-size:11px;color:#3a5080;">
            Automated message from Savills ICC — please do not reply.
          </p>
        </td></tr>
      </table>
    </td></tr>
  </table>
</body>
</html>"""

    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = "Savills ICC — Your OTP Code"
        msg["From"]    = OTP_SENDER_EMAIL
        msg["To"]      = email
        msg.attach(MIMEText(html_body, "html"))

        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as smtp:
            smtp.login(OTP_SENDER_EMAIL, OTP_SENDER_PASSWORD)
            smtp.sendmail(OTP_SENDER_EMAIL, email, msg.as_string())

        return jsonify({"success": True}), 200

    except Exception as e:
        return jsonify({"success": False, "error": f"Failed to send email: {e}"}), 500


@app.route("/api/verify_otp", methods=["POST"])
def verify_otp():
    err = require_login()
    if err:
        return err

    data      = request.get_json()
    email     = (data.get("email") or "").strip()
    submitted = (data.get("otp")   or "").strip()

    otp_data = session.get("otp_data")
    if not otp_data:
        return jsonify({"success": False, "error": "No OTP found. Please request a new one."}), 400
    if otp_data.get("email") != email:
        return jsonify({"success": False, "error": "OTP email mismatch."}), 400
    if time.time() > otp_data.get("expires", 0):
        session.pop("otp_data", None)
        return jsonify({"success": False, "error": "OTP has expired. Please request a new one."}), 400
    if submitted != otp_data.get("code"):
        return jsonify({"success": False, "error": "Incorrect OTP. Please try again."}), 400

    session.pop("otp_data", None)
    return jsonify({"success": True}), 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)