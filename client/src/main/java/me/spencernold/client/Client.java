package me.spencernold.client;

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

    public Client(String address, int port) throws IOException {
        socket = new Socket(address, port);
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
    }

    public void send(byte[] data) throws IOException {
        ByteBuffer buf = ByteBuffer.allocate(data.length + 4);
        buf.putInt(data.length);
        buf.put(data);
        data = buf.array();
        output.write(data);
        output.flush();
    }

    @Override
    public void close() throws IOException {
        socket.close();
    }
}
