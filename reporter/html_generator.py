import os
import json
import base64

def generate_standalone_html(report_dict, tips=False):
    """
    Generate a standalone HTML report by embedding CSS, JS, and JSON data
    into the standalone report template. With *tips*, the footer also
    points at InfraScan Cloud.
    """
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    # Paths to assets
    template_path = os.path.join(base_dir, 'templates', 'index.html')
    css_path = os.path.join(base_dir, 'static', 'style.css')
    js_path = os.path.join(base_dir, 'static', 'app.js')
    pdf_js_path = os.path.join(base_dir, 'static', 'pdf_generator.js')
    logo_path = os.path.join(base_dir, 'static', 'images', 'soldevelo.png')
    logo_main_path = os.path.join(base_dir, 'static', 'images', 'logo_transparent.png')

    # Read files
    try:
        with open(template_path, 'r', encoding='utf-8') as f:
            html_content = f.read()

        with open(css_path, 'r', encoding='utf-8') as f:
            css_content = f.read()

        with open(js_path, 'r', encoding='utf-8') as f:
            js_content = f.read()

        with open(pdf_js_path, 'r', encoding='utf-8') as f:
            pdf_js_content = f.read()

        with open(logo_path, 'rb') as f:
            logo_b64 = base64.b64encode(f.read()).decode('utf-8')

        with open(logo_main_path, 'rb') as f:
            logo_main_b64 = base64.b64encode(f.read()).decode('utf-8')
    except Exception as e:
        import logging
        logging.error(f"Failed to read assets for HTML generation: {e}")
        return f"<html><body><h1>Error generating HTML report</h1><p>{str(e)}</p></body></html>"

    # Encode report data before embedding it in the document.
    json_data_str = json.dumps(report_dict, separators=(',', ':'))
    json_b64 = base64.b64encode(json_data_str.encode('utf-8')).decode('utf-8')

    html_content = html_content.replace('__SOLDEVELO_LOGO__', f'data:image/png;base64,{logo_b64}')
    html_content = html_content.replace('__INFRASCAN_LOGO__', f'data:image/png;base64,{logo_main_b64}')
    html_content = html_content.replace('<!-- REPORT_STYLES -->', f'<style>\n{css_content}\n</style>')
    injected_script = (
        '<script>\n'
        f'window.CLI_INJECTED_DATA_B64 = "{json_b64}";\n'
        f'{pdf_js_content}\n{js_content}\n'
        '</script>'
    )
    html_content = html_content.replace('<!-- REPORT_SCRIPTS -->', injected_script)

    if tips:
        from reporter.cloud_tip import TIP_LINK_TEXT, TIP_TEXT, cloud_url
        tip_html = (f'<p style="font-size: 0.9rem; opacity: 0.8; margin-top: 4px;">{TIP_TEXT}: '
                    f'<a href="{cloud_url("html-report")}" target="_blank">{TIP_LINK_TEXT}</a></p>\n        ')
        html_content = html_content.replace("</footer>", tip_html + "</footer>", 1)

    return html_content
