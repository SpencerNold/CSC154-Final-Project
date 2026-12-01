package me.spencernold.client;

import me.spencernold.crypto.*;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.util.*;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;

public class Handshake {

    private static final int NONCE_LENGTH = 12;

    private final Map<String, Function<String[], Boolean>> mappings = new HashMap<>() {{
        put("init_handled", parts -> handleInitHandled(parts));
        put("list_handled", parts -> handleListHandled(parts));
        put("start_handled", parts -> handleStartHandled(parts));
        put("relay1", parts -> handleRelay1(parts));
        put("relay3", parts -> handleRelay3(parts));
        put("relay5", parts -> handleRelay5(parts));
        put("error", parts -> handleError(parts));
    }};

    private final Map<String, Queue<String>> sendingMessageQueue = new HashMap<>();
    private final Map<String, Queue<PendingRelay>> pendingRelays = new HashMap<>();
    private final Set<String> pendingKeyRequests = new HashSet<>();
    private final Map<String, PublicKey> publicKeyCache = new HashMap<>();
    private final Map<String, Long> highestAcceptedMessageNumbers = new HashMap<>();
    private final Map<String, SecretKey> sharedSecretCache = new HashMap<>();

    private final String username;
    private final KeyPair keyPair;
    private final AtomicLong messageNumber = new AtomicLong();

    private State state = State.NONE;
    private Client client;

    public Handshake(String username, KeyPair keyPair) {
        this.username = username;
        this.keyPair = keyPair;
    }

    public boolean handle(byte[] data) {
        String in = new String(data, StandardCharsets.UTF_8);
        String[] parts = in.split("\\|");
        String type = parts[0];
        Function<String[], Boolean> function = mappings.get(type);
        if (function == null) return false;
        return function.apply(Arrays.copyOfRange(parts, 1, parts.length));
    }

    public void sendInit(Client client, String username, PublicKey key) throws IOException {
        this.state = State.CONNECTED;
        this.client = client;
        String out = String.format("init|%s|%s", username, RSA.toPEM(key));
        client.send(out.getBytes(StandardCharsets.UTF_8));
    }

    public boolean sendList() throws IOException {
        if (state != State.AUTHENTICATED) return false;
        client.send("list".getBytes(StandardCharsets.UTF_8));
        return true;
    }

    public boolean sendMessage(String username, String message) {
        if (state != State.AUTHENTICATED) return false;
        Queue<String> queue = sendingMessageQueue.getOrDefault(username, new LinkedList<>());
        queue.add(message);
        if (!sendingMessageQueue.containsKey(username)) sendingMessageQueue.put(username, queue);
        if (publicKeyCache.containsKey(username)) {
            return relaySharedSecret(username);
        }
        return requestPublicKey(username);
    }

    private boolean requestPublicKey(String username) {
        if (!pendingKeyRequests.add(username)) return true;
        System.out.println("Requesting " + username + "'s public key...");
        String out = "start|" + username;
        try {
            client.send(out.getBytes(StandardCharsets.UTF_8));
            return true;
        } catch (IOException e) {
            pendingKeyRequests.remove(username);
            return false;
        }
    }

    private boolean relaySharedSecret(String username) {
        if (sharedSecretCache.containsKey(username)) {
            relayMessages(username);
        } else {
            System.out.println("Establishing a shared secret with " + username + "...");
            String b64AndEncryptedSharedSecret;
            try {
                SecretKey key = KeyGen.genAESKey();
                sharedSecretCache.put(username, key);
                PublicKey publicKey = publicKeyCache.get(username);
                byte[] cipherText = RSA.encrypt(publicKey, key.getEncoded());
                b64AndEncryptedSharedSecret = Hash.toB64(cipherText);
            } catch (GeneralSecurityException e) {
                return false;
            }
            String body = this.username + "|" + username + "|" + b64AndEncryptedSharedSecret;
            String out = buildSigned("relay0", body);
            if (out == null) return false;
            try {
                client.send(out.getBytes(StandardCharsets.UTF_8));
            } catch (IOException e) {
                return false;
            }
        }
        return true;
    }

    private String buildSigned(String type, String body) {
        byte[] signature;
        try {
            signature = RSA.sign(keyPair.getPrivate(), body.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            return null;
        }
        return type + "|" + body + "|" + Hash.toB64(signature);
    }

    private void relayReady(String username) throws IOException {
        String body = this.username + "|" + username;
        String out = buildSigned("relay2", body);
        if (out == null) return;
        client.send(out.getBytes(StandardCharsets.UTF_8));
    }

    private void relayMessages(String username) {
        Queue<String> messages = sendingMessageQueue.get(username);
        if (messages == null || messages.isEmpty()) return;
        List<String> copy = new ArrayList<>(messages.size());
        String line;
        while ((line = messages.poll()) != null) {
            System.out.printf("[you->%s] %s\n", username, line);
            copy.add(line);
        }
        SecretKey key = sharedSecretCache.get(username);
        String message = String.join("\n", copy);
        String body;
        try {
            byte[] cipherText = AES.encrypt(key, message.getBytes(StandardCharsets.UTF_8));
            byte[] encryptedKey = RSA.encrypt(publicKeyCache.get(username), key.getEncoded());
            String nonceB64 = Hash.toB64(Arrays.copyOfRange(cipherText, 0, NONCE_LENGTH));
            String ctB64 = Hash.toB64(Arrays.copyOfRange(cipherText, NONCE_LENGTH, cipherText.length));
            body = String.join("|", this.username, username, Long.toString(messageNumber.incrementAndGet()), Long.toString(System.currentTimeMillis()), Hash.toB64(encryptedKey), nonceB64, ctB64);
        } catch (GeneralSecurityException e) {
            return;
        }
        String out = buildSigned("relay4", body);
        if (out == null) return;
        try {
            client.send(out.getBytes(StandardCharsets.UTF_8));
        } catch (IOException ignored) {
        }
    }

    public void sendCloseGracefully() throws IOException {
        client.send("close".getBytes(StandardCharsets.UTF_8));
    }

    private boolean handleInitHandled(String[] parts) {
        if (parts.length != 1) return false;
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
        if (parts.length == 0) System.out.println("No other users have joined");
        else System.out.println("Users: " + String.join(", ", parts));
        return true;
    }

    private boolean handleStartHandled(String[] parts) {
        if (parts.length != 2) return false;
        String username = parts[0];
        pendingKeyRequests.remove(username);
        PublicKey key;
        try {
            key = RSA.fromPEM(parts[1]);
        } catch (GeneralSecurityException e) {
            pendingRelays.remove(username);
            System.out.println(username + " does not have a valid PEM public key.");
            return true;
        }
        publicKeyCache.put(username, key);
        System.out.println("Received " + username + "'s public key.");
        Queue<PendingRelay> pending = pendingRelays.remove(username);
        if (pending != null) {
            while (!pending.isEmpty()) {
                PendingRelay relay = pending.poll();
                Function<String[], Boolean> handler = mappings.get(relay.type());
                if (handler == null) return false;
                if (!handler.apply(relay.parts())) return false;
            }
        }
        Queue<String> outgoing = sendingMessageQueue.get(username);
        if (outgoing != null && !outgoing.isEmpty()) return relaySharedSecret(username);
        return true;
    }

    private enum VerificationResult {
        VERIFIED, REJECTED, PENDING, ERROR
    }

    private record PendingRelay(String type, String[] parts) {
    }

    private VerificationResult verifyRelaySignature(String type, String[] parts) {
        String sender = parts[0];
        String receiver = parts[1];
        if (!receiver.equals(username)) {
            System.err.println("Rejected relay: wrong recipient.");
            return VerificationResult.REJECTED;
        }
        PublicKey publicKey = publicKeyCache.get(sender);
        if (publicKey == null) {
            pendingRelays.computeIfAbsent(sender, k -> new LinkedList<>()).add(new PendingRelay(type, parts));
            return requestPublicKey(sender) ? VerificationResult.PENDING : VerificationResult.ERROR;
        }
        try {
            byte[] signature = Hash.fromB64(parts[parts.length - 1]);
            byte[] body = String.join("|", Arrays.copyOfRange(parts, 0, parts.length - 1)).getBytes(StandardCharsets.UTF_8);
            if (RSA.verify(publicKey, body, signature)) return VerificationResult.VERIFIED;
        } catch (GeneralSecurityException | IllegalArgumentException ignored) {
        }
        System.err.println("Rejected relay: invalid signature.");
        return VerificationResult.REJECTED;
    }

    private boolean handleRelay1(String[] parts) {
        if (parts.length != 4) return false;
        VerificationResult result = verifyRelaySignature("relay1", parts);
        if (result != VerificationResult.VERIFIED) return result != VerificationResult.ERROR;
        String sender = parts[0];
        try {
            byte[] encryptedKey = Hash.fromB64(parts[2]);
            byte[] decryptedKey = RSA.decrypt(keyPair.getPrivate(), encryptedKey);
            try {
                if (decryptedKey.length != 32) return true;
                SecretKey key = new SecretKeySpec(decryptedKey, "AES");
                sharedSecretCache.put(sender, key);
                System.out.println("Established a shared secret with " + sender + ".");
                relayReady(sender);
            } finally {
                Arrays.fill(decryptedKey, (byte) 0);
            }
            relayMessages(sender);
        } catch (GeneralSecurityException | IOException | IllegalArgumentException e) {
            System.err.println("Shared secret error: " + e.getMessage());
            return false;
        }
        return true;
    }

    private boolean handleRelay3(String[] parts) {
        if (parts.length != 3) return false;
        VerificationResult result = verifyRelaySignature("relay3", parts);
        if (result != VerificationResult.VERIFIED) return result != VerificationResult.ERROR;
        String sender = parts[0];
        if (!sharedSecretCache.containsKey(sender)) return true;
        relayMessages(sender);
        return true;
    }

    private boolean handleRelay5(String[] parts) {
        if (parts.length != 8) return false;
        String sender = parts[0];
        long number;
        try {
            number = Long.parseLong(parts[2]);
        } catch (NumberFormatException e) {
            System.err.println("Invalid message number from " + sender);
            return true;
        }
        if (number <= 0) {
            System.err.println("Invalid message number from " + sender);
            return true;
        }
        long highest = highestAcceptedMessageNumbers.getOrDefault(sender, 0L);
        if (number <= highest) {
            System.err.printf("Rejected replay from %s: message %d is at or below %d.%n", sender, number, highest);
            return true;
        }
        VerificationResult result = verifyRelaySignature("relay5", parts);
        if (result != VerificationResult.VERIFIED) return result != VerificationResult.ERROR;
        SecretKey key = sharedSecretCache.get(sender);
        if (key == null) {
            System.err.println("No shared secret with " + sender);
            return true;
        }
        try {
            byte[] keyBytes = RSA.decrypt(keyPair.getPrivate(), Hash.fromB64(parts[4]));
            try {
                if (!MessageDigest.isEqual(key.getEncoded(), keyBytes))
                    throw new GeneralSecurityException("Encrypted key does not match shared secret");
            } finally {
                Arrays.fill(keyBytes, (byte) 0);
            }
            byte[] nonce = Hash.fromB64(parts[5]);
            if (nonce.length != NONCE_LENGTH) throw new GeneralSecurityException("Invalid nonce length");
            byte[] ciphertext = Hash.fromB64(parts[6]);
            byte[] encrypted = ByteBuffer.allocate(nonce.length + ciphertext.length).put(nonce).put(ciphertext).array();
            byte[] decrypted = AES.decrypt(key, encrypted);
            highestAcceptedMessageNumbers.put(sender, number);
            String message = new String(decrypted, StandardCharsets.UTF_8);
            for (String line : message.split("\n", -1))
                System.out.printf("[%s->you] [verified] %s%n", sender, line);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            System.err.println("Failed to decrypt message from " + sender + ": " + e.getMessage());
        }
        return true;
    }

    private boolean handleError(String[] parts) {
        if (parts.length != 2) return false;
        boolean fatal;
        try {
            fatal = Boolean.parseBoolean(parts[0]);
        } catch (Exception ignored) {
            return false;
        }
        System.err.println(parts[1]);
        return fatal;
    }
}
