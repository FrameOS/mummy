## A chunk or WebSocket frame that states a length near the top of an int
## closes its own connection and nothing else: added to what was already
## received the length wrapped to a negative number, which passed the limit in
## a -d:danger build (a copy past the buffer) and raised out of the serving
## thread in the others.

import mummy, std/nativesockets, std/os, std/posix, std/strutils

const port = Port(8082)

proc websocketHandler(
  websocket: WebSocket,
  event: WebSocketEvent,
  message: Message
) {.gcsafe.} =
  discard

proc handler(request: Request) =
  if request.path == "/ws":
    discard request.upgradeToWebSocket()
  else:
    request.respond(200, body = $request.body.len)

let server = newServer(handler, websocketHandler)

var requesterThread: Thread[void]

proc openTcpSocket(): SocketHandle =
  result = createNativeSocket(
    Domain.AF_INET, SockType.SOCK_STREAM, Protocol.IPPROTO_TCP, false
  )
  if result == osInvalidSocket:
    raiseOSError(osLastError())
  let ai = getAddrInfo(
    "localhost", port,
    Domain.AF_INET, SockType.SOCK_STREAM, Protocol.IPPROTO_TCP
  )
  try:
    if result.connect(ai.ai_addr, ai.ai_addrlen.SockLen) < 0:
      raiseOSError(osLastError())
  finally:
    freeAddrInfo(ai)
  # A connection the server neither answers nor closes fails the test instead
  # of hanging it.
  var timeout = Timeval(tv_sec: posix.Time(5))
  discard setsockopt(
    result, SOL_SOCKET, SO_RCVTIMEO, timeout.addr, sizeof(timeout).SockLen
  )

proc sendAll(socket: SocketHandle, data: string) =
  if socket.send(data.cstring, data.len.cint, 0) < 0:
    raiseOSError(osLastError())

proc receive(socket: SocketHandle): string =
  result = newString(4096)
  let n = socket.recv(result[0].addr, result.len.cint, 0)
  doAssert n >= 0, "nothing came and the connection stayed open"
  result.setLen(n)

proc exchange(data: string): string =
  let socket = openTcpSocket()
  socket.sendAll(data)
  result = socket.receive()
  socket.close()

proc requesterProc() {.thread.} =
  server.waitUntilReady()

  const chunked = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"

  # An ordinary chunked body.
  doAssert exchange(chunked & "3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n").endsWith("5")

  for length in ["7fffffffffffffff", "7ffffffffffffffe", "7fffffff", "7ffffffe"]:
    # The first chunk is what the second's length is added to.
    doAssert exchange(chunked & "1\r\nA\r\n" & length & "\r\nBB") == ""
    doAssert exchange(chunked & length & "\r\nBB") == ""

  for length in ["\xff\xff\xff\xff", "\x80\x00\x00\x00", "\x7f\xff\xff\xff"]:
    let socket = openTcpSocket()
    socket.sendAll(
      "GET /ws HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" &
      "Sec-WebSocket-Version: 13\r\n" &
      "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    )
    doAssert "101" in socket.receive()
    # A fragment of one byte, then one that states the length.
    socket.sendAll("\x01\x81\x00\x00\x00\x00A")
    socket.sendAll("\x00\xff\x00\x00\x00\x00" & length & "\x00\x00\x00\x00BB")
    doAssert socket.receive() == ""
    socket.close()

  # Still serving.
  doAssert exchange("GET / HTTP/1.1\r\n\r\n").endsWith("0")

  echo "Done, shut down the server"
  server.close()

createThread(requesterThread, requesterProc)

server.serve(port)
joinThread(requesterThread)
