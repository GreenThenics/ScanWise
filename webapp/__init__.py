import os
from flask import Flask
from flask_login import LoginManager
from flask_pymongo import PyMongo
from pymongo.errors import ServerSelectionTimeoutError
from flask_ckeditor import CKEditor

mongo = PyMongo()
mongo_connected = True
ckeditor = CKEditor()
login_manager = LoginManager()

def create_app():
    app = Flask(__name__)
    app.config['SECRET_KEY'] = "secretkey"
    app.config['MONGO_URI'] = "mongodb+srv://<username>:<password>@cluster0.2muhvr7.mongodb.net/form_db?retryWrites=true&w=majority&appName=Cluster0"
    app.config['UPLOAD_FOLDER'] = os.path.join(app.root_path, 'uploads')
    app.config['CKEDITOR_SERVE_LOCAL'] = True

    
    mongo.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"
    
    try:
        mongo.cx.server_info()
        app.config['mongo_connected'] = True
    except ServerSelectionTimeoutError as e:
        print("MongoDB connection failed:", str(e))
        app.config['mongo_connected'] = False

    from .routes import routes
    from  auth.auth import auth_bp
    from recons import recons
    from vulnerability.vuln import vuln
    from manual.manual import manual
    from report import report

    app.register_blueprint(routes, url_prefix='/')
    app.register_blueprint(auth_bp, url_prefix='/auth')
    app.register_blueprint(recons, url_prefix='/recon')
    app.register_blueprint(vuln, url_prefix='/vuln_scan')
    app.register_blueprint(manual, url_prefix='/manual')
    app.register_blueprint(report, url_prefix='/report')

    return app
