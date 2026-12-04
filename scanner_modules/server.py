import http.server
import socketserver
import json
import os
import shutil

class ConfigServer:
    def __init__(self, port=8001, config_file='config.json', html_file='modules.html'):
        self.port = port
        self.config_file = config_file
        self.html_file = html_file

    def run(self):
        # We need a custom handler to serve the HTML file at root and handle API requests
        config_file_path = os.path.abspath(self.config_file)
        html_file_path = os.path.abspath(self.html_file)
        modules_db_path = os.path.abspath('modules.json')

        class Handler(http.server.SimpleHTTPRequestHandler):
            def _trusted(self):
                # loopback bind alone does not stop browser-origin writes (CSRF /
                # DNS rebinding): require a loopback Host and same-origin fetches
                host = (self.headers.get('Host') or '').split(':')[0]
                if host not in ('127.0.0.1', 'localhost'):
                    return False
                sfs = self.headers.get('Sec-Fetch-Site')
                return sfs in (None, 'same-origin', 'none')

            def do_HEAD(self):
                # Same whitelist as GET; HEAD must not carry a body
                if not self._trusted():
                    self.send_error(403)
                    return
                if self.path in ('/', '/index.html', '/config'):
                    self.send_response(200)
                    self.send_header('Content-type',
                                     'application/json' if self.path == '/config' else 'text/html')
                    self.end_headers()
                else:
                    self.send_error(404)

            def do_GET(self):
                if not self._trusted():
                    self.send_error(403)
                    return
                if self.path == '/' or self.path == '/index.html':
                    if not os.path.exists(html_file_path):
                        self.send_error(404)
                        return
                    self.send_response(200)
                    self.send_header('Content-type', 'text/html')
                    self.end_headers()
                    with open(html_file_path, 'rb') as f:
                        self.copyfile(f, self.wfile)
                elif self.path == '/config':
                    self.send_response(200)
                    self.send_header('Content-type', 'application/json')
                    self.end_headers()
                    if os.path.exists(config_file_path):
                        with open(config_file_path, 'r') as f:
                            config = json.load(f)
                        # Never expose scan credentials over the config API
                        config.pop('password', None)
                        payload = json.dumps(config).encode()
                        self.wfile.write(payload)
                    else:
                        self.wfile.write(b'{}')
                else:
                    # Serve other files if needed, or 404
                    self.send_error(404)

            def _known_module(self, module, port=None):
                # Only module paths present in modules.json may reach the config;
                # anything else would be injected into the msfconsole script.
                # When a port is given it must be a valid TCP port AND the module
                # must be registered under exactly that port (wrong-service probing).
                try:
                    if port is not None and not (0 < int(port) < 65536):
                        return False
                except (TypeError, ValueError):
                    return False
                if not os.path.exists(modules_db_path):
                    return False
                with open(modules_db_path, 'r') as f:
                    modules_db = json.load(f)
                if port is not None:
                    return any(
                        mod['path'] == module
                        for mod in modules_db.get(str(int(port)), [])
                    )
                return any(
                    mod['path'] == module
                    for mods in modules_db.values()
                    for mod in mods
                )

            def do_POST(self):
                if not self._trusted():
                    self.send_error(403)
                    return
                if self.path == '/config':
                    try:
                        content_length = int(self.headers.get('Content-Length', 0))
                        if content_length <= 0:
                            raise ValueError('missing body')
                        data = json.loads(self.rfile.read(content_length))
                        if not isinstance(data, dict):
                            raise ValueError('non-object JSON')
                    except (ValueError, TypeError):
                        self.send_response(400)
                        self.send_header('Content-type', 'application/json')
                        self.end_headers()
                        self.wfile.write(b'{"status": "error", "message": "invalid request body"}')
                        return

                    # data: { port: "80", module: "path/to/mod", selected: true/false }
                    if not self._known_module(data.get('module'), data.get('port')):
                        self.send_response(400)
                        self.send_header('Content-type', 'application/json')
                        self.end_headers()
                        self.wfile.write(b'{"status": "error", "message": "unknown module"}')
                        return
                    if not self.update_config(data):
                        self.send_response(400)
                        self.send_header('Content-type', 'application/json')
                        self.end_headers()
                        self.wfile.write(b'{"status": "error", "message": "invalid update"}')
                        return

                    self.send_response(200)
                    self.send_header('Content-type', 'application/json')
                    self.end_headers()
                    self.wfile.write(b'{"status": "ok"}')
                else:
                    self.send_error(404)

            def update_config(self, data):
                try:
                    port = str(data.get('port'))
                    int(port)
                except (TypeError, ValueError):
                    return False
                module = data.get('module')
                selected = data.get('selected')

                if not port or not module:
                    return False

                try:
                    if os.path.exists(config_file_path):
                        with open(config_file_path, 'r') as f:
                            config = json.load(f)
                    else:
                        config = {
                            "firm_name": "Unknown",
                            "subnet": "0.0.0.0/0",
                            "scan_type": "all",
                            "tcp_ports": [],
                            "udp_ports": [],
                            "modules": {}
                        }

                    if 'modules' not in config: config['modules'] = {}
                    if 'tcp_ports' not in config: config['tcp_ports'] = []
                    if 'udp_ports' not in config: config['udp_ports'] = []
                    # Remove legacy target_ports if present
                    if 'target_ports' in config: del config['target_ports']

                    # Load modules DB to check protocol
                    protocol = 'tcp'
                    if os.path.exists(modules_db_path):
                        with open(modules_db_path, 'r') as f:
                            modules_db = json.load(f)
                            if port in modules_db:
                                for mod in modules_db[port]:
                                    if mod['path'] == module:
                                        protocol = mod.get('info', {}).get('protocol', 'tcp')
                                        break

                    if selected:
                        # Add module
                        if port not in config['modules']:
                            config['modules'][port] = []
                        
                        if module not in config['modules'][port]:
                            config['modules'][port].append(module)
                            
                        # Add port to appropriate list
                        port_int = int(port)
                        if protocol == 'udp':
                            if port_int not in config['udp_ports']:
                                config['udp_ports'].append(port_int)
                                config['udp_ports'].sort()
                        else:
                            if port_int not in config['tcp_ports']:
                                config['tcp_ports'].append(port_int)
                                config['tcp_ports'].sort()
                    else:
                        # Remove module
                        if port in config['modules']:
                            if module in config['modules'][port]:
                                config['modules'][port].remove(module)
                            
                            # If no modules left for port, remove port from lists
                            if not config['modules'][port]:
                                del config['modules'][port]
                                port_int = int(port)
                                if port_int in config['tcp_ports']:
                                    config['tcp_ports'].remove(port_int)
                                if port_int in config['udp_ports']:
                                    config['udp_ports'].remove(port_int)

                    # atomic write (tmp + os.replace): a concurrent CLI reader or a
                    # crash mid-dump must never see a truncated config.json
                    tmp_path = config_file_path + '.tmp'
                    with open(tmp_path, 'w') as f:
                        json.dump(config, f, indent=4)
                    os.replace(tmp_path, config_file_path)

                except Exception as e:
                    print(f"Error updating config: {e}")
                    return False
                return True

        print(f"Serving {self.html_file} at http://127.0.0.1:{self.port}")
        # allow quick serve restarts while old sockets sit in TIME_WAIT
        socketserver.TCPServer.allow_reuse_address = True
        with socketserver.TCPServer(("127.0.0.1", self.port), Handler) as httpd:
            try:
                httpd.serve_forever()
            except KeyboardInterrupt:
                print("\nServer stopped.")

