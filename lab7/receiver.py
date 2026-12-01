from http.server import BaseHTTPRequestHandler, HTTPServer
import json
class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        data=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        print(json.dumps({'path':self.path,'payload':data},ensure_ascii=False),flush=True)
        self.send_response(200);self.end_headers();self.wfile.write(b'ok')
    def log_message(self,*args):pass
HTTPServer(('0.0.0.0',8080),Handler).serve_forever()
