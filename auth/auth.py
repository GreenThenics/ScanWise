from flask import Blueprint, render_template, request, redirect, session, url_for, flash
from flask_login import login_user, logout_user, login_required, UserMixin, current_user
from webapp import login_manager, mongo
from werkzeug.security import generate_password_hash, check_password_hash
from bson import ObjectId
from datetime import datetime
from flask_dance.contrib.google import google
from oauthlib.oauth2.rfc6749.errors import TokenExpiredError

auth_bp = Blueprint("auth", __name__, template_folder="templates", static_folder="static")
TRUSTED_DOMAINS = ["gmail.com", "outlook.com", "protonmail.com"]

class User(UserMixin):
    def __init__(self, user_dict):
        self.id = str(user_dict["_id"])
        self.username = user_dict["username"]
        self.role = user_dict.get("role", "user")

@login_manager.user_loader
def load_user(user_id):
    u = mongo.db.users.find_one({"_id": ObjectId(user_id)})
    return User(u) if u else None

@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        email = request.form["email"].strip()
        password = request.form["password"].strip()
        confirm = request.form["confirm"].strip()

        domain = email.split("@")[-1]
        if domain not in TRUSTED_DOMAINS:
            flash("Only Gmail, Outlook, and ProtonMail are allowed.", "danger")
            return redirect(url_for("auth.register"))

        if mongo.db.users.find_one({"username": username}):
            flash("Username already exists!", "danger")
            return redirect(url_for("auth.register"))

        if password != confirm:
            flash("Passwords do not match!", "danger")
            return redirect(url_for("auth.register"))

        hashed_pw = generate_password_hash(password)

        mongo.db.users.insert_one({
            "username": username,
            "email": email,
            "password": hashed_pw,
            "role": "admin" if mongo.db.users.count_documents({}) == 0 else "user",
            "created_at": datetime.utcnow()
        })
        
        flash("Registration successful. Please log in.", "success")
        return redirect(url_for("auth.login"))

    return render_template("register.html")

@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"].strip()
        user = mongo.db.users.find_one({"username": username})

        if user and check_password_hash(user["password"], password):
            login_user(User(user), remember=True, fresh=True)
            mongo.db.users.update_one(
                {"_id": ObjectId(user["_id"])},
                {"$set": {"last_login": datetime.utcnow()}}
            )
            session["user_id"] = str(user["_id"])
            session["username"] = user["username"]
            flash(f"Welcome, {user['username']}!", "success")
            return redirect(url_for("routes.handle_form"))
        else:
            flash("Invalid credentials", "danger")
    return render_template("login.html")

@auth_bp.route("/logout")
@login_required
def logout():
    flash("Logged out successfully", "info")
    logout_user()
    return redirect(url_for("auth.login"))
