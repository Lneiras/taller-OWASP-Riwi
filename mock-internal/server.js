const http = require('http');
http.createServer((req,res)=>{
  res.setHeader('Content-Type','text/plain; charset=utf-8');
  if(req.url==='/health') return res.end('mock-internal: healthy');
  if(req.url==='/metadata-demo') return res.end('TRAINING ONLY: mock metadata endpoint. Fake token: MOCK-TOKEN-123. No real credentials.');
  if(req.url==='/admin-demo') return res.end('TRAINING ONLY: mock internal admin endpoint. Demo message: internal dashboard placeholder.');
  res.statusCode=404; res.end('Mock internal service. Routes: /health, /metadata-demo, /admin-demo');
}).listen(8090,'0.0.0.0',()=>console.log('mock internal listening on 8090'));
