package me.spencernold.server;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.util.*;
import java.util.function.BiFunction;

public class Handshake {

    private static Handshake instance;

    private final Map<String, BiFunction<Client, String[], Boolean>> mappings = new HashMap<>() {{
        put("init", (client, parts) -> handleInit(client, parts));
        put("close", (client, parts) -> handleClose(client, parts));
        put("list", (client, parts) -> handleList(client, parts));
        put("start", (client, parts) -> handleStart(client, parts));
    }};

    private final Map<String, Connection> connections = new HashMap<>();

    private Handshake() {
        instance = this;
    }

    public boolean handle(Client client, byte[] data) {
        String in = new String(data, StandardCharsets.UTF_8);
        String[] parts = in.split("\\|");
        String type = parts[0];
        BiFunction<Client, String[], Boolean> function = mappings.get(type);
        if (function == null)
            return false;
        return function.apply(client, Arrays.copyOfRange(parts, 1, parts.length));
    }

    private boolean handleInit(Client client, String[] parts) {
        if (parts.length != 2)
            return false;
        String username = parts[0];
        try {
            PublicKey key = RSA.fromPEM(parts[1]);
            boolean action = !connections.containsKey(username);
            send(client, "init_handled|" + action);
            if (action) {
                client.setUsername(username);
                connections.put(username, new Connection(username, client, key));
            }
        } catch (IOException e) {
            return false;
        } catch (GeneralSecurityException e) {
            try {
                sendError(client, "failed to decode PEM");
            } catch (IOException ex) {
                e.addSuppressed(ex);
            }
            return true;
        }
        return true;
    }

    private boolean handleList(Client client, String[] parts) {
        if (parts.length != 0)
            return false;
        if (client.getUsername() == null || !connections.containsKey(client.getUsername())) {
            try {
                sendError(client, "You are not authenticated.");
            } catch (IOException ignored) {
            }
            return false;
        }
        List<String> users = connections.keySet().stream().filter(s -> !s.equals(client.getUsername())).toList();
        try {
            send(client, "list_handled|" + String.join("|", users));
        } catch (IOException e) {
            return false;
        }
        return true;
    }

    private boolean handleStart(Client client, String[] parts) {
        if (parts.length != 1)
            return false;
        // TODO Start Connection Here
        return true;
    }

    private boolean handleClose(Client client, String[] parts) {
        try {
            unregister(client.getUsername());
        } catch (IOException ignored) {
        }
        return true;
    }

    private void sendError(Client client, String message) throws IOException {
        send(client, "error|" + message);
    }

    private void send(Client client, String out) throws IOException {
        client.send(out.getBytes(StandardCharsets.UTF_8));
    }

    public void unregister(String username) throws IOException {
        if (username == null || !connections.containsKey(username))
            return;
        Connection connection = connections.remove(username);
        if (connection != null)
            connection.client().close();
    }

    public static Handshake get() {
        return instance == null ? new Handshake() : instance;
    }
}
