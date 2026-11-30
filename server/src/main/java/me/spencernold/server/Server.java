package me.spencernold.server;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class Server {

    private final ServerSocket server;
    private final ExecutorService executor;
    private final Handshake handshake;


    public Server(int port) throws IOException {
        server = new ServerSocket(port);
        executor = Executors.newCachedThreadPool();
        handshake = Handshake.get();
    }

    public void listen() throws IOException {
        System.out.println("Starting Server on port: " + server.getLocalPort());
        while (!server.isClosed()) {
            Socket socket = server.accept();
            String ip = socket.getInetAddress().getHostName();
            int port = socket.getPort();
            System.out.println("Connect: " + ip + ":" + port);
            Client client = new Client(socket);
            executor.submit(() -> {
                try {
                    client.listen(data -> {
                        boolean result = handshake.handle(client, data);
                        if (!result) {
                            try {
                                System.err.println("Dropped malformed connection: " + ip + ":" + port);
                                client.close();
                            } catch (IOException ignored) {
                            }
                        }
                    });
                } catch (IOException e) {
                    System.err.println("Dropped faulty connection: " + ip + ":" + port);
                }
            });
        }
    }
}
