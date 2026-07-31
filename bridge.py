import socket
import threading
import hashlib
import base64
import sys


WS_HOST = '0.0.0.0'
WS_PORT = 8081
TCP_HOST = '127.0.0.1'
TCP_PORT = 8080
BUFFER_SIZE = 4096

def handle_handshake(sock):
    """Performs the WebSocket handshake."""
    try:
        request = b""
        while b"\r\n\r\n" not in request:
            chunk = sock.recv(BUFFER_SIZE)
            if not chunk:
                return False
            request += chunk
            if len(request) > 8192:  
                return False
                
        headers = request.decode('utf-8', errors='ignore').split('\r\n')
        ws_key = None
        for line in headers:
            if line.lower().startswith('sec-websocket-key:'):
                ws_key = line.split(':', 1)[1].strip()
                break
                
        if not ws_key:
            return False
            
        
        guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        accept_val = base64.b64encode(
            hashlib.sha1((ws_key + guid).encode('utf-8')).digest()
        ).decode('utf-8')
        
        response = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Accept: {}\r\n\r\n"
        ).format(accept_val)
        
        sock.sendall(response.encode('utf-8'))
        return True
    except Exception as e:
        print(f"Handshake failed: {e}")
        return False

def recv_ws_frame(sock):
    """Receives and decodes a single WebSocket frame."""
    try:
        header = sock.recv(2)
        if not header or len(header) < 2:
            return None
            
        fin_opcode = header[0]
        mask_len = header[1]
        
        opcode = fin_opcode & 0x0F
        if opcode == 0x8:  
            return None
            
        masked = (mask_len & 0x80) != 0
        payload_len = mask_len & 0x7F
        
        if payload_len == 126:
            len_bytes = sock.recv(2)
            if len(len_bytes) < 2:
                return None
            payload_len = int.from_bytes(len_bytes, byteorder='big')
        elif payload_len == 127:
            len_bytes = sock.recv(8)
            if len(len_bytes) < 8:
                return None
            payload_len = int.from_bytes(len_bytes, byteorder='big')
            
        mask_key = b""
        if masked:
            mask_key = sock.recv(4)
            if len(mask_key) < 4:
                return None
                
        payload = b""
        while len(payload) < payload_len:
            chunk = sock.recv(payload_len - len(payload))
            if not chunk:
                return None
            payload += chunk
            
        if masked:
            payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
            
        return payload
    except Exception as e:
        print(f"Error receiving WS frame: {e}")
        return None

def make_ws_frame(payload_bytes):
    """Encodes a payload into an unmasked WebSocket text frame."""
    header = bytearray([0x81])  
    payload_len = len(payload_bytes)
    
    if payload_len < 126:
        header.append(payload_len)
    elif payload_len < 65536:
        header.append(126)
        header.extend(payload_len.to_bytes(2, byteorder='big'))
    else:
        header.append(127)
        header.extend(payload_len.to_bytes(8, byteorder='big'))
        
    return bytes(header + payload_bytes)

def forward_tcp_to_ws(tcp_sock, ws_sock, done_event):
    """Reads from the TCP socket and forwards to the WebSocket client."""
    try:
        while not done_event.is_set():
            data = tcp_sock.recv(BUFFER_SIZE)
            if not data:
                break
            ws_frame = make_ws_frame(data)
            ws_sock.sendall(ws_frame)
    except Exception as e:
        print(f"TCP to WS forwarding error: {e}")
    finally:
        done_event.set()

def handle_client(ws_sock, client_address):
    """Handles the lifecycle of a bridged client connection."""
    print(f"New connection from Browser Client: {client_address}")
    
    if not handle_handshake(ws_sock):
        ws_sock.close()
        return
        
    print(f"WebSocket handshake successful with {client_address}")
    
    
    tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        tcp_sock.connect((TCP_HOST, TCP_PORT))
        print(f"Successfully bridged {client_address} to C++ Server ({TCP_HOST}:{TCP_PORT})")
    except Exception as e:
        print(f"Failed to connect to C++ server: {e}")
        ws_sock.close()
        return

    done_event = threading.Event()
    
    
    tcp_thread = threading.Thread(
        target=forward_tcp_to_ws, 
        args=(tcp_sock, ws_sock, done_event),
        daemon=True
    )
    tcp_thread.start()
    
    
    try:
        while not done_event.is_set():
            payload = recv_ws_frame(ws_sock)
            if payload is None:
                break
            if len(payload) > 0:
                tcp_sock.sendall(payload)
    except Exception as e:
        print(f"WS to TCP forwarding error: {e}")
    finally:
        done_event.set()
        print(f"Closing bridge connection for client: {client_address}")
        try:
            ws_sock.close()
        except:
            pass
        try:
            tcp_sock.close()
        except:
            pass

def main():
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    
    try:
        server_sock.bind((WS_HOST, WS_PORT))
        server_sock.listen(5)
        print(f"WebSocket bridge server started.")
        print(f"Listening on ws://{WS_HOST}:{WS_PORT}")
        print(f"Forwarding to TCP server at {TCP_HOST}:{TCP_PORT}")
    except Exception as e:
        print(f"Failed to start bridge server: {e}")
        sys.exit(1)
        
    try:
        while True:
            client_sock, client_address = server_sock.accept()
            client_thread = threading.Thread(
                target=handle_client,
                args=(client_sock, client_address),
                daemon=True
            )
            client_thread.start()
    except KeyboardInterrupt:
        print("\nBridge server shutting down.")
    finally:
        server_sock.close()

if __name__ == '__main__':
    main()
