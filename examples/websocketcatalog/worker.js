// Independent read-only worker traffic begins after an explicit Cua control.
let socket;
onmessage=({data})=>{
 if(data==='connect'&&!socket){
  socket=new WebSocket(location.origin.replace('http','ws')+'/live');
  socket.onopen=()=>socket.send(JSON.stringify({query:'worker-only',password:'fixture-private-worker'}));
 }else if(data==='close'&&socket){socket.close()}
};
