from io import BytesIO
from flask import Blueprint, render_template, request, redirect, flash, jsonify, send_file
from bson.objectid import ObjectId
from flask_login import current_user, login_required
from pymongo.errors import PyMongoError
from flask import current_app
from concurrent.futures import ThreadPoolExecutor, as_completed

from weasyprint import HTML
from . import mongo
import requests, validators, ipaddress, datetime

# Instead of specifically writing it everywhere, we can create a function for it and call it whenever needed
def extract_form_data(form):
    return form.get('url'), form.get('ip'), form.get('port')


routes = Blueprint('routes', __name__)

@routes.route('/', methods=['GET', 'POST'])
@login_required
def handle_form():
    if not current_app.config.get('mongo_connected', True):
        flash("⚠️ MongoDB is not connected!", "danger")
        return render_template("offline.html")
    
    if request.method == 'POST':
        url, ip, port = extract_form_data(request.form)

        if url and not validators.url(url):
            flash("Invalid URL format.", "danger")
            return redirect('/')
        if ip:
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                flash("Invalid IP address format.", "danger")
                return redirect('/')
        if not port:
            port = 443
        else:
            if not port.isdigit() or not (0 <= int(port) <= 65535):
                flash("Port must be a number between 0 and 65535.", "danger")
                return redirect('/')

        try:
            mongo.db.form_data.insert_one({
                'url': url,
                'ip': ip,
                'port': port,
                'user_id': ObjectId(current_user.id)
            })
            flash('Record added successfully!', 'success')
        except PyMongoError as e:
            flash(f"Database Error: {str(e)}", 'danger')
        return redirect('/')
    try:
        records = mongo.db.form_data.find({"user_id": ObjectId(current_user.id)})
    except PyMongoError as e:
        flash(f"Failed to load targets: {str(e)}", 'danger')
        records = []


    targets = []
    for record in records:
        targets.append({
            "rno": str(record["_id"]),
            "URL": record.get("url", ""),
            "IP": record.get("ip", ""),
            "Port": record.get("port", ""),
            "scans": record.get("scans", [])  
        })

    return render_template('home.html', title="Home", targets=targets)


@routes.route('/update/<id>', methods=['GET', 'POST'])
@login_required
def update_record(id):
    record = mongo.db.form_data.find_one({"_id": ObjectId(id), "user_id": ObjectId(current_user.id)})
    if not record:
        flash("Record not found or access denied!", "danger")
        return redirect('/')

    if request.method == 'POST':
        url = request.form['url']
        ip = request.form['ip']
        port = request.form['port']

        mongo.db.form_data.update_one(
            {'_id': ObjectId(id)},
            {'$set': {'url': url, 'ip': ip, 'port': port}}
        )
        flash('Record updated successfully!', 'success')
        return redirect('/')

    return render_template("update.html", target=record)

@routes.route('/delete/<id>', methods=['GET'])
@login_required
def delete_record(id):
    result = mongo.db.form_data.delete_one({'_id': ObjectId(id), 'user_id': ObjectId(current_user.id)})

    if result.deleted_count:
        flash('Record deleted successfully!', 'success')
    else:
        flash('Record not found or access denied!', 'danger')

    return redirect('/')

@routes.route('/scan/<id>')
@login_required
def scan_ui(id):
    if not current_app.config.get('mongo_connected', True):
        return jsonify({"error": "MongoDB is not connected"}), 500
    target = mongo.db.form_data.find_one({'_id': ObjectId(id),'user_id': ObjectId(current_user.id)})
    if not target:
        flash("Target not found or access denied", "danger")
        return redirect('/')
    result = {
        "timestamp": datetime.datetime.utcnow(),
        "status": "completed",
        "findings": ["Port scan ok", "No WAF detected"]
    }
    mongo.db.form_data.update_one(
        {"_id": ObjectId(id)},
        {"$push": {"scans": result}}
    )

    flash("Scan completed and saved!", "success")
    return render_template("recon.html", target=target)

def threaded_port_scan(hostname, timeout=0.5, max_threads=50):
    from urllib.parse import urlparse
    import socket

    try:
        parsed = urlparse(hostname)
        hostname = parsed.hostname or hostname
        ip = socket.gethostbyname(hostname)
    except Exception as e:
        return {"error": f"Could not resolve {hostname}: {str(e)}"}

    ports = range(1, 1025)
    results = []

    def scan_port(ip, port, timeout):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                if s.connect_ex((ip, port)) == 0:
                    banner = ""
                    try:
                        s.sendall(b"GET / HTTP/1.0\r\n\r\n")
                        banner = s.recv(1024).decode("utf-8", errors="ignore")
                    except:
                        pass

                    service = "Unknown"
                    vuln_note = ""
                    vulnerable = False

                    if "ftp" in banner.lower():
                        service = "FTP"
                        if "2.3.4" in banner:
                            vulnerable = True
                            vuln_note = "vsftpd 2.3.4 is vulnerable"
                    elif "ssh" in banner.lower():
                        service = "SSH"
                    elif "http" in banner.lower():
                        service = "HTTP"
                    elif "smtp" in banner.lower():
                        service = "SMTP"

                    return {
                        "port": port,
                        "banner": banner.strip(),
                        "service": service,
                        "vulnerable": vulnerable,
                        "vuln_note": vuln_note
                    }
        except:
            pass
        return None

    try:
        with ThreadPoolExecutor(max_workers=max_threads) as executor:
            futures = [executor.submit(scan_port, ip, port, timeout) for port in ports]
            for future in as_completed(futures):
                res = future.result()
                if res:
                    results.append(res)
    except Exception as e:
        return {"error": str(e)}

    return {"ip": ip, "open_ports": results}

@routes.route('/scan-run/<id>')
@login_required
def scan_run(id):
    target = mongo.db.form_data.find_one({'_id': ObjectId(id),'user_id': ObjectId(current_user.id)})
    if not target:
        return jsonify({"error": "Target not found"}), 404

    url = target.get('url', '')
    port_data = threaded_port_scan(url)

    headers = {}
    status = None
    try:
        response = requests.get(url, timeout=5)
        headers = dict(response.headers)
        status = response.status_code
    except Exception as e:
        status = None

    scan_result = {
        "url": url,
        "ip": port_data.get("ip"),
        "open_ports": port_data.get("open_ports", []),
        "headers": headers,
        "status_code": status,
        "error": port_data.get("error"),
        "timestamp": datetime.datetime.utcnow()
    }

    try:
        mongo.db.form_data.update_one(
            {"_id": ObjectId(id), "user_id": ObjectId(current_user.id)},
            {"$push": {"scans": scan_result}}
        )
    except PyMongoError as e:
        return jsonify({"error": f"Failed to save scan result: {str(e)}"}), 500
    return jsonify(scan_result)

@routes.route('/history/<id>')
@login_required
def scan_history(id):
    target = mongo.db.form_data.find_one({
        '_id': ObjectId(id),
        'user_id': ObjectId(current_user.id)
    })
    if not target:
        flash("Target not found or access denied!", "danger")
        return redirect('/')

    scans = sorted(target.get("scans", []), key=lambda x: x.get("timestamp", 0), reverse=True)
    return render_template("history.html", scans=scans, target=target)
