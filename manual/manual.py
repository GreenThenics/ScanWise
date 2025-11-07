import os
from datetime import datetime
from bson import ObjectId
from flask import current_app, flash, jsonify, render_template, request, redirect, send_from_directory, session, url_for
from flask_login import login_required, current_user
from werkzeug.utils import secure_filename
from . import manual
from webapp import mongo

UPLOAD_FOLDER = "uploads"
ALLOWED_EXT = {"png", "jpg", "jpeg", "gif", "webp"}

def allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXT

@manual.route("/")
@login_required
def notes():
    docs = mongo.db.form_data.find({"user_id": ObjectId(current_user.id)})
    notes = []
    for doc in docs:
        if "scans" in doc:
            for s in doc["scans"]:
                if s.get("type") == "manual_note":
                    s["target_id"] = str(doc["_id"])
                    notes.append(s)
    notes = sorted(notes, key=lambda x: x.get("created_at", ""), reverse=True)
    return render_template("notes.html", notes=notes)

@manual.route("/new", methods=["GET", "POST"])
def new_note():
    if "user_id" not in session:
        flash("You must be logged in to save notes.", "danger")
        return redirect(url_for("auth.login"))

    if request.method == "POST":
        title = request.form.get("title", "").strip()
        content_html = request.form.get("note_content", "").strip()

        if not title or not content_html:
            return render_template("notes_new.html", errors=["Title and content required"], form_data=request.form)

        now = datetime.utcnow()
        user_id = ObjectId(session["user_id"])

        doc = {
            "_id": ObjectId(),
            "type": "manual_note",
            "title": title,
            "content": content_html,
            "created_at": now,
            "updated_at": now
        }

        try:
            mongo.db.form_data.update_one(
                {"user_id": user_id},
                {"$push": {"scans": doc}},
                upsert=True
            )
            flash("Note saved successfully!", "success")
            return redirect(url_for("manual.notes"))
        except Exception as e:
            return render_template("notes_new.html", errors=[f"Failed to save note: {e}"], form_data=request.form)

    targets = list(mongo.db.targets.find({}, {"_id": 1, "name": 1}))
    return render_template("notes_new.html", targets=targets)

@manual.route("/edit/<note_id>", methods=["GET", "POST"])
@login_required
def edit_note(note_id):
    user_doc = mongo.db.form_data.find_one(
    {"user_id": ObjectId(current_user.id), "scans._id": ObjectId(note_id)},
    {"scans.$": 1}
    )
    note = user_doc["scans"][0] if user_doc and "scans" in user_doc else None
    if not note:
        flash("Note not found.", "danger")
        return redirect(url_for("manual.notes"))

    if request.method == "POST":
        new_title = request.form.get("title", "").strip()
        new_content = request.form.get("note_content", "").strip()

        mongo.db.form_data.update_one(
            {"user_id": ObjectId(current_user.id), "scans._id": ObjectId(note_id)},
            {"$set": {
                "scans.$.title": new_title,
                "scans.$.content": new_content, 
                "scans.$.updated_at": datetime.utcnow()
            }}
        )
        flash("Note updated successfully!", "success")
        return redirect(url_for("manual.notes"))

    return render_template("notes_new.html", note=note)

@manual.route("/delete/<note_id>", methods=["POST"])
@login_required
def delete_note(note_id):
    mongo.db.form_data.update_one(
        {"user_id": ObjectId(current_user.id)},
        {"$pull": {"scans": {"_id": ObjectId(note_id)}}}
    )
    flash("Note deleted successfully!", "success")
    return redirect(url_for("manual.notes"))

@manual.route('/upload', methods=['POST'])
@login_required
def upload_image():
    file = request.files.get('upload')
    if not file or file.filename == '':
        return jsonify({"uploaded": 0, "error": {"message": "No file uploaded"}}), 400

    if not allowed_file(file.filename):
        return jsonify({"uploaded": 0, "error": {"message": "Invalid file type"}}), 400

    filename = secure_filename(file.filename)
    upload_folder = os.path.join(current_app.root_path, 'uploads')
    os.makedirs(upload_folder, exist_ok=True)

    file.save(os.path.join(upload_folder, filename))

    file_url = url_for('manual.uploaded_file', filename=filename, _external=True)
    return jsonify({"uploaded": 1, "fileName": filename, "url": file_url})


@manual.route('/uploads/<filename>')
def uploaded_file(filename):
    upload_folder = os.path.join(current_app.root_path, 'uploads')
    return send_from_directory(upload_folder, filename)
