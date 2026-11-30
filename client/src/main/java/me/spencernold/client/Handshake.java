package me.spencernold.client;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.function.BiFunction;
import java.util.function.Function;

public class Handshake {

    private final Map<String, Function<String[], Boolean>> mappings = new HashMap<>() {{
        put("init_handled", parts -> handleInitHandled(parts));
        put("list_handled", parts -> handleListHandled(parts));
        put("error", parts -> handleError(parts));
    }};

    private State state = State.NONE;
    private Client client;

    public boolean handle(byte[] data) {
        String in = new String(data, StandardCharsets.UTF_8);
        String[] parts = in.split("\\|");
        String type = parts[0];
        Function<String[], Boolean> function = mappings.get(type);
        if (function == null)
            return false;
        return function.apply(Arrays.copyOfRange(parts, 1, parts.length));
    }

    public void sendInit(Client client, String username, PublicKey key) throws IOException {
        this.state = State.CONNECTED;
        this.client = client;
        String out = String.format("init|%s|%s", username, RSA.toPEM(key));
        client.send(out.getBytes(StandardCharsets.UTF_8));
    }

    public boolean sendList() throws IOException {
        if (state != State.AUTHENTICATED)
            return false;
        client.send("list".getBytes(StandardCharsets.UTF_8));
        return true;
    }

    public boolean sendStart(String username) throws IOException {
        if (state != State.AUTHENTICATED)
            return false;
        String out = "start|" + username;
        client.send(out.getBytes(StandardCharsets.UTF_8));
        return true;
    }

    public void sendCloseGracefully() throws IOException {
        client.send("close".getBytes(StandardCharsets.UTF_8));
    }

    private boolean handleInitHandled(String[] parts) {
        if (parts.length != 1)
            return false;
        boolean action;
        try {
            action = Boolean.parseBoolean(parts[0]);
        } catch (Exception e) {
            return false;
        }
        state = State.AUTHENTICATED;
        return action;
    }

    private boolean handleListHandled(String[] parts) {
        if (parts.length == 0)
            System.out.println("No other users have joined");
        else
            System.out.println("Users: " + String.join(", ", parts));
        return true;
    }

    private boolean handleError(String[] parts) {
        if (parts.length != 1)
            return false;
        System.err.println(parts[0]);
        return false;
    }
}
