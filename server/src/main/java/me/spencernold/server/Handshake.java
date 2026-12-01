package me.spencernold.server;

import me.spencernold.crypto.*;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BiFunction;

public class Handshake {

    private static Handshake instance;

    private final Map<String, BiFunction<Client, String[], Boolean>> mappings = new ConcurrentHashMap<>() {{
        put("init", (client, parts) -> handleInit(client, parts));
        put("close", (client, parts) -> handleClose(client));
        put("list", (client, parts) -> handleList(client, parts));
        put("start", (client, parts) -> handleStart(client, parts));
        put("relay0", (client, parts) -> handleRelay(client, 1, parts));
        put("relay2", (client, parts) -> handleRelay(client, 3, parts));
        put("relay4", (client, parts) -> handleRelay(client, 5, parts));
    }};

    private final Map<String, Connection> connections = new HashMap<>();

    private Handshake() {
        instance = this;
    }

    public boolean handle(Client client, byte[] data) {
        String in = new String(data, StandardCharsets.UTF_8);
        System.out.println(in);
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
        if (username.contains(" "))
            return false;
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
                sendError(client, "Failed to decode PEM.", true);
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
                sendError(client, "You are not authenticated.", true);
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
        String username = parts[0];
        try {
            if (!connections.containsKey(username)) {
                sendError(client, "[" + username + "] No connected user of this username.", false);
                return true;
            }
            Connection connection = connections.get(username);
            PublicKey key = connection.key();
            send(client, "start_handled|" + username + "|" + RSA.toPEM(key));
        } catch (IOException ignored) {
            return false;
        }
        return true;
    }

    private boolean handleRelay(Client client, int num, String[] parts) {
        if (parts.length < 2)
            return false;
        String receiver = parts[1];
        try {
            if (!connections.containsKey(receiver)) {
                sendError(client, "[" + receiver + "] No connected user of this username.", false);
                return true;
            }
            Connection connection = connections.get(receiver);
            if (Main.evilMode == EvilMode.CIPHERTEXT && num == 5) {
                byte[] data = Hash.fromB64(parts[5]);
                data[0]++;
                parts[5] = Hash.toB64(data);
            } else if (Main.evilMode == EvilMode.NUMBER && num == 5) {
                long number = Long.parseLong(parts[2]);
                parts[2] = Long.toString(number - 1);
            } else if (Main.evilMode == EvilMode.WRONG_CLIENT && num == 5) {
                Set<String> set = new HashSet<>(connections.keySet());
                set.removeAll(Set.of(parts[0], parts[1]));
                String uname = set.stream().findFirst().orElse(null);
                if (uname == null)
                    System.out.println("Unnabe to do EvileMode.WRONG_CLIENT, there is only 2 clients connected.");
                else
                    parts[1] = uname;
            }
            send(connection.client(), "relay" + num + "|" + String.join("|", parts));
            if (Main.evilMode == EvilMode.REPLAY)
                send(connection.client(), "relay" + num + "|" + String.join("|", parts));
        } catch (IOException e) {
            return false;
        }
        return true;
    }

    private boolean handleClose(Client client) {
        try {
            unregister(client.getUsername());
        } catch (IOException ignored) {
        }
        return true;
    }

    private void sendError(Client client, String message, boolean fatal) throws IOException {
        send(client, "error|" + fatal + "|" + message);
    }

    private void send(Client client, String out) throws IOException {
        client.send(out.getBytes(StandardCharsets.UTF_8));
    }

    public void unregister(String username) throws IOException {
        if (username == null || !connections.containsKey(username))
            return;
        Connection connection = connections.remove(username);
        if (connection != null) {
            Client client = connection.client();
            System.out.println("Disconnect: " + client.getAddress() + ":" + client.getPort());
            client.close();
        }
    }

    public static Handshake get() {
        return instance == null ? new Handshake() : instance;
    }
}
