import java.io.*;
import java.net.*;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

public class Server {
    private static final int PORT = 6001;
    private static final List<ClientHandler> clients = new CopyOnWriteArrayList<>();

    public static void main(String[] args) {
        System.out.println("[SERVER] Listening on port " + PORT);
        try (ServerSocket ss = new ServerSocket(PORT)) {
            while (true) {
                Socket sock = ss.accept();
                ClientHandler ch = new ClientHandler(sock);
                clients.add(ch);
                new Thread(ch).start();
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    static class ClientHandler implements Runnable {
        private Socket socket;
        private DataInputStream dis;
        private DataOutputStream dos;
        private CryptoUtils crypto;

        ClientHandler(Socket s) { this.socket = s; }

        public void run() {
            try {
                dis = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
                dos = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));

                crypto = CryptoUtils.performDHAsServer(dis, dos);
                System.out.println("[SERVER] DH completed with " + socket.getRemoteSocketAddress());

                while (true) {
                    int len = dis.readInt();
                    byte[] payload = new byte[len];
                    dis.readFully(payload);

                    // store encrypted only
                    try (FileOutputStream fos = new FileOutputStream("server_messages.txt", true)) {
                        fos.write(payload);
                        fos.write('\n');
                    }

                    String plain;
                    try { plain = crypto.decrypt(payload); } 
                    catch (Exception e) { continue; }

                    // broadcast to other clients
                    for (ClientHandler other : clients) {
                        if (other == this) continue;
                        try {
                            byte[] outPayload = other.crypto.encrypt(plain);
                            synchronized (other.dos) {
                                other.dos.writeInt(outPayload.length);
                                other.dos.write(outPayload);
                                other.dos.flush();
                            }
                        } catch (Exception ex) { ex.printStackTrace(); }
                    }
                }
            } catch (Exception e) {
                System.out.println("[SERVER] Client disconnected: " + socket.getRemoteSocketAddress());
            } finally { cleanup(); }
        }

        private void cleanup() {
            clients.remove(this);
            try { if (dis != null) dis.close(); } catch (Exception ignored) {}
            try { if (dos != null) dos.close(); } catch (Exception ignored) {}
            try { if (socket != null) socket.close(); } catch (Exception ignored) {}
        }
    }
}