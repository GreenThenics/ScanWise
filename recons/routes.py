import datetime
from bson import ObjectId
import builtwith
from flask import render_template, request, current_app, flash, redirect, url_for, session, jsonify
import os
import dns.resolver
import requests
from . import recons
from concurrent.futures import ThreadPoolExecutor, as_completed, CancelledError
from urllib.parse import urlparse
from datetime import timedelta
from webapp import mongo
from pymongo.errors import PyMongoError

scan_active = False
scan_cancelled = False
executor = None
futures = []

dns_records = [
    'A', 'AAAA', 'CNAME', 'MX', 'NS', 'PTR', 'TXT',
    'SOA', 'SRV', 'NAPTR', 'CAA', 'DNSKEY', 'RRSIG', 'DS',
    'NSEC', 'NSEC3', 'TLSA', 'SPF'
]

def resolve_subdomain(domain, sub):
    global scan_cancelled
    if scan_cancelled:
        raise CancelledError()
    
    subs = f"{sub.strip()}.{domain}"
    try:
        answers = dns.resolver.resolve(subs, 'A', lifetime=3)
        if answers:
            return subs
    except:
        return None

def resolve_subdomains(domain, sublist):
    global scan_cancelled, executor, futures
    resolved = []
    
    with ThreadPoolExecutor(max_workers=50) as executor:
        futures = [executor.submit(resolve_subdomain, domain, sub) for sub in sublist]
        for future in as_completed(futures):
            if scan_cancelled:
                executor.shutdown(wait=False)
                raise CancelledError()
            result = future.result()
            if result:
                resolved.append(result)
    return sorted(resolved)

@recons.before_request
def before_request():
    session.permanent = True
    current_app.permanent_session_lifetime = timedelta(minutes=30)

@recons.after_request
def add_header(response):
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    return response

@recons.route('/stop-scan', methods=['POST'])
def stop_scan():
    global scan_cancelled, executor, futures
    scan_cancelled = True
    
    for future in futures:
        future.cancel()
    
    if executor:
        executor.shutdown(wait=False)
    
    return jsonify({'status': 'scan stopped'})

@recons.route('/', methods=['GET', 'POST'])
def enum():
    global scan_active, scan_cancelled
    
    if request.method == 'POST':
        scan_active = True
        scan_cancelled = False
        action = request.form.get('scan')
        input_domain = request.form.get('domain') or request.form.get('url')

        if not input_domain:
            flash("Domain is required.", "warning")
            return redirect(url_for('recons.enum'))

        try:
            if not input_domain.startswith(('http://', 'https://')):
                input_domain = 'http://' + input_domain
            
            parsed = urlparse(input_domain)
            domain = parsed.netloc
            
            if domain.startswith('www.'):
                domain = domain[4:]
            
            dns_domain = domain.split(':')[0]
            
            tech_url = f"https://{domain}" if not input_domain.startswith('http') else input_domain
        except Exception as e:
            flash(f"Invalid domain/URL format: {str(e)}", "danger")
            return redirect(url_for('recons.enum'))

        subdomains = []
        dns_results = {}
        tech_result = None
        tech_error = None
        scan_error = None

        try:
            # Subdomain enumeration
            if action == 'subdomain':
                wordlist_file = request.files.get('wordlist')
                if not wordlist_file or wordlist_file.filename == '':
                    flash("Please upload a wordlist file (.txt) for subdomain scan.", "warning")
                    return redirect(url_for('recons.enum'))

                if not wordlist_file.filename.endswith('.txt'):
                    flash("Only .txt wordlist files are supported.", "warning")
                    return redirect(url_for('recons.enum'))

                filepath = os.path.join(current_app.config['UPLOAD_FOLDER'], wordlist_file.filename)
                wordlist_file.save(filepath)

                with open(filepath, 'r') as f:
                    wordlist = f.read().splitlines()

                subdomains = resolve_subdomains(dns_domain, wordlist)
                if not subdomains:
                    flash("No subdomains found.", "info")

            # DNS enumeration
            elif action == 'dns':
                for record in dns_records:
                    if scan_cancelled:
                        raise CancelledError()
                    try:
                        answer = dns.resolver.resolve(dns_domain, record, raise_on_no_answer=False, lifetime=5)
                        if answer.rrset:
                            dns_results[record] = [r.to_text() for r in answer]
                    except dns.resolver.NoAnswer:
                        dns_results[record] = [f"No {record} record."]
                    except dns.exception.Timeout:
                        dns_results[record] = [f"{record} query timed out."]
                    except Exception as e:
                        dns_results[record] = [f"Error: {str(e)}"]

            # Technology detection
            elif action == 'tech-detect':
                try:
                    if scan_cancelled:
                        raise CancelledError()
                        
                    response = requests.get(tech_url, timeout=5, headers={'User-Agent': 'Mozilla/5.0'}, allow_redirects=True)
                    headers = dict(response.headers)
                    technologies = []

                    bw_result = builtwith.parse(tech_url)
                    for tech, items in bw_result.items():
                        technologies.extend([f"{tech}: {item}" for item in items])

                    server = headers.get('Server')
                    x_powered_by = headers.get('X-Powered-By')
                    if server:
                        technologies.append(f"Server: {server}")
                    if x_powered_by:
                        technologies.append(f"X-Powered-By: {x_powered_by}")

                    tech_result = {
                        'headers': headers,
                        'technologies': technologies
                    }

                except Exception as e:
                    tech_error = str(e)
                    flash(f"Technology detection failed: {str(e)}", "danger")

        except CancelledError:
            scan_error = "Scan was cancelled by user"
            flash("Scan was cancelled", "info")
        except Exception as e:
            scan_error = str(e)
            flash(f"Error during scan: {str(e)}", "danger")
        finally:
            scan_active = False
            scan_cancelled = False

        # Store results in session and redirect
        session['scan_results'] = {
            'action': action,
            'domain': domain,
            'input_url': input_domain,
            'subdomains': subdomains,
            'dns_results': dns_results,
            'tech_result': tech_result,
            'tech_error': tech_error,
            'scan_error': scan_error
        }
        return redirect(url_for('recons.enum'))

    # GET request handling
    scan_results = session.get('scan_results')
    if scan_results:
        return render_template(
            "enum.html", 
            title="Recon", 
            subdomains=scan_results['subdomains'], 
            dns_results=scan_results['dns_results'], 
            domain=scan_results['domain'], 
            tech_result=scan_results['tech_result'], 
            tech_error=scan_results['tech_error'],
            scan_error=scan_results.get('scan_error')
        )

    return render_template("enum.html", title="Recon")

@recons.route('/clear')
def clear():
    upload_dir = current_app.config['UPLOAD_FOLDER']
    for f in os.listdir(upload_dir):
        try:
            os.remove(os.path.join(upload_dir, f))
        except:
            pass
    session.pop('scan_results', None)
    return redirect(url_for('recons.enum'))

@recons.route('/clear-session', methods=['POST'])
def clear_session():
    session.pop('scan_results', None)
    return '', 204

@recons.route('/save-recon-scan', methods=['POST'])
def save_recon_scan():
    if "user_id" not in session:
        return jsonify({"error": "User not logged in"}), 403

    scan_results = session.get("scan_results")
    if not scan_results:
        return jsonify({"error": "No scan results to save"}), 400

    try:
        user_id = session["user_id"]  # make sure your login stores this in session
        target_url = scan_results.get("input_url")
        timestamp = datetime.datetime.utcnow()

        # Upsert into form_data like other scans
        mongo.db.form_data.update_one(
            {"user_id": ObjectId(user_id), "url": target_url},
            {"$push": {"scans": {
                "type": "recon",
                "action": scan_results.get("action"),
                "subdomains": scan_results.get("subdomains"),
                "dns_results": scan_results.get("dns_results"),
                "tech_result": scan_results.get("tech_result"),
                "tech_error": scan_results.get("tech_error"),
                "scan_error": scan_results.get("scan_error"),
                "timestamp": timestamp
            }}},
            upsert=True
        )


        return jsonify({"success": True, "message": "Recon scan saved to history!"})
    except PyMongoError as e:
        return jsonify({"error": f"Failed to save scan result: {str(e)}"}), 500