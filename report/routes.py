from flask import render_template, request, send_file, jsonify, Response
from flask_login import login_required, current_user
from bson import ObjectId
from webapp import mongo
from datetime import datetime
from . import report
import io
import csv
import json
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet

styles = getSampleStyleSheet()
normal = styles["Normal"]
buffer = io.BytesIO()

def format_details(scan):
    details_list = []

    for key, value in scan.items():
        if key not in ["_id", "user_id", "timestamp", "scan_type", "action"]:
            if isinstance(value, list):
                for item in value:
                    if isinstance(item, dict):
                        status = item.get("status", "").lower()
                        color = "red" if status == "vulnerable" else "green"

                        formatted = "<br/>".join([
                            f"<b>Type:</b> {item.get('type','')}",
                            f"<b>Status:</b> <font color='{color}'>{item.get('status','')}</font>",
                            f"<b>URL:</b> {item.get('url','')}",
                            f"<b>Parameter:</b> {item.get('parameter','')}",
                            f"<b>Payload:</b> {item.get('payload','')}",
                            f"<b>Message:</b> {item.get('message','')}"
                        ])
                        details_list.append(f"• {formatted}<br/><br/>")
                    else:
                        details_list.append(f"• {item}<br/><br/>")
            else:
                details_list.append(f"<b>{key.capitalize()}:</b> {value}<br/><br/>")

    return Paragraph("".join(details_list) if details_list else "N/A", normal)


def get_filtered_scans(target_id, include_past=True, scan_type="all"):
    target = mongo.db.form_data.find_one({
        '_id': ObjectId(target_id),
        'user_id': ObjectId(current_user.id)
    })
    if not target:
        return None, []

    scans = target.get('scans', [])
    if not include_past:
        latest_scans = {}
        for scan in scans:
            key = scan.get('scan_type') or scan.get('action') or 'unknown'
            if key not in latest_scans or scan.get('timestamp') > latest_scans[key].get('timestamp'):
                latest_scans[key] = scan
        scans = list(latest_scans.values())

    if scan_type != 'all':
        scans = [s for s in scans if (s.get('scan_type') or s.get('action') or s.get('type') or '').lower() == scan_type]
    scans.sort(key=lambda x: x.get('timestamp', datetime.min), reverse=True)

    return target, scans


def build_vuln_table(findings):
    """Build a formatted table for vulnerability findings (XSS/SQLi)"""
    table_data = [["Type", "URL", "Parameter", "Payload", "Status", "Message"]]
    
    for finding in findings:
        if isinstance(finding, dict):
            typ = finding.get("type", "")
            url = finding.get("url", "")
            param = finding.get("parameter", "")
            payload = finding.get("payload", "")
            status = finding.get("status", "")
            message = finding.get("message", "")
            
            table_data.append([
                Paragraph(typ, styles['Normal']),
                Paragraph(url, styles['Normal']),
                Paragraph(param, styles['Normal']),
                Paragraph(payload, styles['Normal']),
                Paragraph(status, styles['Normal']),
                Paragraph(message, styles['Normal'])
            ])
    
    table = Table(table_data, colWidths=[65, 140, 80, 110, 60, 120])
    table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#dc3545")),  # Red for header
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, 0), 10),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#dee2e6")),
        ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor("#f8f9fa")),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('LEFTPADDING', (0, 0), (-1, -1), 4),
        ('RIGHTPADDING', (0, 0), (-1, -1), 4),
    ]))
    return table


@login_required
@report.route('/<target_id>')
def generate_report(target_id):
    include_past = request.args.get('include_past', 'true').lower() == 'true'
    scan_type = request.args.get('scan_type', 'all').lower()

    target, scans = get_filtered_scans(target_id, include_past, scan_type)
    if not target:
        return "Target not found or access denied", 404

    return render_template(
        'report.html',
        target=target,
        scans=scans
    )


@login_required
@report.route('/download/<target_id>')
def download_report(target_id):
    file_format = request.args.get("format", "pdf").lower()
    include_past = request.args.get('include_past', 'true').lower() == 'true'
    scan_type = request.args.get('scan_type', 'all').lower()

    target, scans = get_filtered_scans(target_id, include_past, scan_type)
    if not target:
        return "Target not found or access denied", 404

    if file_format == "json":
        return jsonify({"target": target.get("url"), "scans": scans})

    elif file_format == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["Scan Type", "Timestamp", "Details"])

        for scan in scans:
            writer.writerow([
                scan.get("scan_type") or scan.get("action") or "Unknown",
                scan.get("timestamp"),
                json.dumps(scan, default=str)
            ])

        output.seek(0)
        return Response(
            output,
            mimetype="text/csv",
            headers={"Content-Disposition": f"attachment; filename=scan_report_{target_id}.csv"}
        )

    elif file_format == "pdf":
        try:
            buffer = io.BytesIO()
            
            doc = SimpleDocTemplate(buffer, pagesize=letter)
            styles = getSampleStyleSheet()
            elements = []
            
            title_style = styles['Title']
            title_style.alignment = 1
            title_style.spaceAfter = 20
            
            heading_style = styles['Heading2']
            heading_style.spaceBefore = 12
            heading_style.spaceAfter = 6
            
            elements.append(Paragraph("SECURITY SCAN REPORT", title_style))
            elements.append(Spacer(1, 10))
            
            meta_data = [
                ["Target URL:", target.get('url', 'N/A')],
                ["Target IP:", target.get('ip', 'N/A')],
                ["Port:", str(target.get('port', 'N/A'))],
                ["Report Date:", datetime.now().strftime("%Y-%m-%d %H:%M:%S")],
                ["Scans Included:", str(len(scans))]
            ]
            
            meta_table = Table(meta_data, colWidths=[120, 400])
            meta_table.setStyle(TableStyle([
                ('FONT', (0, 0), (-1, -1), 'Helvetica'),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('BACKGROUND', (0, 0), (0, -1), colors.HexColor("#f8f9fa")),
                ('TEXTCOLOR', (0, 0), (0, -1), colors.HexColor("#495057")),
                ('ALIGN', (0, 0), (0, -1), 'RIGHT'),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#dee2e6")),
            ]))
            
            elements.append(meta_table)
            elements.append(Spacer(1, 20))
            
            elements.append(Paragraph("SCAN RESULTS", heading_style))
            
            for i, scan in enumerate(scans):
                scan_type = scan.get("scan_type") or scan.get("action", "Unknown")
                timestamp = scan.get("timestamp", "")
                if isinstance(timestamp, datetime):
                    timestamp = timestamp.strftime("%Y-%m-%d %H:%M:%S")
                
                scan_header = f"Scan {i+1}: {scan_type} - {timestamp}"
                elements.append(Paragraph(scan_header, styles['Heading3']))
                
                # Enhanced findings display with formatted table for XSS/SQLi
                if scan.get('findings'):
                    elements.append(Paragraph("Vulnerability Findings:", styles['Heading4']))
                    
                    # Check if findings are structured (XSS/SQLi) or simple strings
                    findings = scan.get('findings', [])
                    if findings and isinstance(findings[0], dict):
                        # Use formatted table for structured findings
                        vuln_table = build_vuln_table(findings)
                        elements.append(vuln_table)
                    else:
                        # Fallback to simple list for string findings
                        for finding in findings:
                            elements.append(Paragraph(f"• {finding}", styles['Normal']))
                    
                    elements.append(Spacer(1, 10))
                
                # REMOVED THE DUPLICATE FINDINGS DISPLAY SECTION
                # The above code now handles all findings display
                
                if scan.get('open_ports'):
                    elements.append(Paragraph("Open Ports:", styles['Heading4']))
                    port_data = [["Port", "Service", "Banner", "Status"]]
                    for port_info in scan.get('open_ports', []):
                        status = "VULNERABLE" if port_info.get('vulnerable') else "Secure"
                        port_data.append([
                            str(port_info.get('port', '')),
                            port_info.get('service', 'Unknown'),
                            port_info.get('banner', '')[:30] + "..." if port_info.get('banner') and len(port_info.get('banner', '')) > 30 else port_info.get('banner', ''),
                            status
                        ])
                    
                    port_table = Table(port_data, colWidths=[50, 80, 150, 80])
                    port_table.setStyle(TableStyle([
                        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#4a90e2")),
                        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                        ('FONTSIZE', (0, 0), (-1, 0), 10),
                        ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor("#f8f9fa")),
                        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#dee2e6")),
                        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                    ]))
                    elements.append(port_table)
                    elements.append(Spacer(1, 10))
                
                if scan.get('headers'):
                    elements.append(Paragraph("HTTP Headers:", styles['Heading4']))
                    header_data = [["Header", "Value"]]
                    
                    wrapped_style = styles['Normal']
                    wrapped_style.fontSize = 8
                    wrapped_style.wordWrap = 'CJK'
                    
                    for header_name, header_value in scan.get('headers', {}).items():
                        if isinstance(header_value, list):
                            formatted_value = ""
                            for i, value in enumerate(header_value):
                                if i > 0:
                                    formatted_value += ", "
                                formatted_value += str(value)
                            value_cell = Paragraph(formatted_value, wrapped_style)
                        else:
                            value_cell = Paragraph(str(header_value), wrapped_style)
                        
                        header_cell = Paragraph(header_name, wrapped_style)
                        header_data.append([header_cell, value_cell])
                    
                    header_table = Table(header_data, colWidths=[100, 400])
                    header_table.setStyle(TableStyle([
                        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#6f42c1")),
                        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                        ('FONTSIZE', (0, 0), (-1, 0), 9),
                        ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor("#f8f9fa")),
                        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#dee2e6")),
                        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                        ('LEFTPADDING', (0, 0), (-1, -1), 4),
                        ('RIGHTPADDING', (0, 0), (-1, -1), 4),
                    ]))
                    elements.append(header_table)
                    elements.append(Spacer(1, 10))
                
                if scan.get('dns_results'):
                    elements.append(Paragraph("DNS Records:", styles['Heading4']))
                    dns_data = [["Record Type", "Values"]]
                    
                    for record_type, values in scan.get('dns_results', {}).items():
                        if isinstance(values, list):
                            values_str = ""
                            for i, value in enumerate(values):
                                if i > 0:
                                    values_str += ", "
                                if len(values_str) + len(str(value)) > 80 and i > 0:
                                    values_str += "\n"
                                values_str += str(value)
                        else:
                            values_str = str(values)
                        
                        dns_data.append([record_type, values_str])
                    
                    dns_table = Table(dns_data, colWidths=[80, 420])
                    dns_table.setStyle(TableStyle([
                        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#20c997")),
                        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                        ('FONTSIZE', (0, 0), (-1, 0), 10),
                        ('FONTSIZE', (0, 1), (-1, -1), 8),
                        ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor("#f8f9fa")),
                        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#dee2e6")),
                        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                        ('LEFTPADDING', (0, 0), (-1, -1), 4),
                        ('RIGHTPADDING', (0, 0), (-1, -1), 4),
                    ]))
                    elements.append(dns_table)
                    elements.append(Spacer(1, 10))
                
                if i < len(scans) - 1:
                    elements.append(PageBreak())
            
            def add_page_number(canvas, doc):
                canvas.saveState()
                canvas.setFont('Helvetica', 8)
                canvas.drawRightString(doc.pagesize[0] - 50, 30, f"Page {doc.page}")
                canvas.restoreState()
            
            doc.build(elements, onFirstPage=add_page_number, onLaterPages=add_page_number)
            
            buffer.seek(0)
            return send_file(
                buffer,
                as_attachment=True,
                download_name=f"security_scan_report_{target_id}.pdf",
                mimetype="application/pdf"
            )
            
        except Exception as e:
            print(f"Error generating PDF: {str(e)}")
            return "Error generating PDF report", 500

@report.route('/select-target')
@login_required
def select_target():
    targets = mongo.db.form_data.find({"user_id": ObjectId(current_user.id)})
    return render_template("report_select.html", targets=targets)