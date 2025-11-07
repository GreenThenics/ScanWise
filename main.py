from flask import send_from_directory
from webapp import create_app

app = create_app()

@app.route('/uploads/<path:filename>')
def uploaded_files(filename):
    return send_from_directory(os.path.join(app.root_path, 'uploads'), filename)

if __name__ == '__main__':
    import os
    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
    app.run(debug=True)