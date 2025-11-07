from flask import Blueprint

recons=Blueprint("recons", __name__, template_folder="templates", static_folder="static")

from . import routes