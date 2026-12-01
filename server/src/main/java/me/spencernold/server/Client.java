package me.spencernold.server;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.util.function.Consumer;

public class Client implements AutoCloseable {

    private final Socket socket;
    private final InputStream input;
    private final OutputStream output;
    private String username;

    public Client(Socket socket) throws IOException {
        this.socket = socket;
        input = socket.getInputStream();
        output = socket.getOutputStream();
    }

    public void listen(Consumer<byte[]> consumer) throws IOException {
        while (!socket.isClosed()) {
            byte[] data = input.readNBytes(4);
            if (data.length != 4)
                break;
            ByteBuffer buf = ByteBuffer.wrap(data);
            int size = buf.getInt();
            data = input.readNBytes(size);
            if (data.length != size)
                break;
            consumer.accept(data);
        }
        Handshake.get().unregister(username);
    }

    public void send(byte[] data) throws IOException {
        ByteBuffer buf = ByteBuffer.allocate(data.length + 4);
        buf.putInt(data.length);
        buf.put(data);
        data = buf.array();
        output.write(data);
        output.flush();
    }

    public void setUsername(String username) {
        this.username = username;
    }

    public String getUsername() {
        return username;
    }

    public String getAddress() {
        return socket.getInetAddress().getHostAddress();
    }

    public int getPort() {
        return socket.getPort();
    }

    @Override
    public void close() throws IOException {
        if (!socket.isClosed())
            socket.close();
    }
}
