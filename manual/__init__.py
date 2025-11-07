from flask import Blueprint

manual = Blueprint('manual', __name__, template_folder='templates', static_folder='static')

from . import manual