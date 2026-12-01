package me.spencernold.client;

import me.spencernold.crypto.*;

import java.io.Console;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.util.Arrays;
import java.util.Scanner;
import java.util.concurrent.atomic.AtomicBoolean;

public class Main {

    public static void main(String[] args) {
        Console console = System.console();
        if (console == null) {
            System.err.println("No console available");
            return;
        }
        String username = console.readLine("Username: ");
        char[] password = console.readPassword("Password: ");
        if (username == null || password == null) {
            System.err.println("Missing username or password");
            return;
        }
        System.out.println("Initializing key pair...");
        KeyPair pair = null;
        try {
            pair = KeyGen.genOrLoadPair(username, password);
        } catch (GeneralSecurityException e) {
            System.err.println("Key gen or load error: " + e.getMessage());
        } catch (IOException e) {
            System.err.println("File I/O issue: " + e.getMessage());
        }
        Arrays.fill(password, '\0');
        if (pair == null)
            return;
        System.out.println("Opening client connection...");
        Handshake handshake = new Handshake(username, pair);
        Client client;
        try {
            client = new Client("localhost", 8192);
        } catch (IOException e) {
            System.err.println("Connection failed: " + e.getMessage());
            return;
        }
        AtomicBoolean shouldBreak = new AtomicBoolean(false);
        new Thread(() -> {
            try {
                client.listen(data -> {
                    boolean result = handshake.handle(data);
                    if (!result) {
                        try {
                            shouldBreak.set(true);
                            System.err.println("Failed to handle input, closing... (press enter to continue)");
                            client.close();
                        } catch (IOException ignored) {
                        }
                    }
                });
            } catch (IOException e) {
                System.err.println("Internal listening error: " + e.getMessage());
                try {
                    client.close();
                } catch (IOException ex) {
                    e.addSuppressed(ex);
                }
                System.exit(1);
            }
        }).start();
        try {
            handshake.sendInit(client, username, pair.getPublic());
        } catch (IOException e) {
            System.err.println("Failed to send init packet: " + e.getMessage());
            return;
        }
        Scanner scanner = new Scanner(System.in);
        while (scanner.hasNextLine()) {
            if (shouldBreak.get())
                break;
            String line = scanner.nextLine();
            if (line.equals("/exit")) {
                run(() -> {
                    handshake.sendCloseGracefully();
                    return true;
                });
                break;
            } else if (line.equals("/help")) {
                System.out.println("Generic help message here");
            } else if (line.equals("/list")) {
                boolean result = run(handshake::sendList);
                if (!result)
                    System.err.println("You are not authenticated yet");
            } else if (line.startsWith("/msg")) {
                String[] parts = line.stripTrailing().split("\\s+", 3);
                if (!parts[0].equals("/msg")) continue;
                if (parts.length < 3) {
                    System.err.println("Usage: /msg <username> <message>");
                    continue;
                }
                boolean result = run(() -> handshake.sendMessage(parts[1], parts[2]));
                if (!result)
                    System.err.println("You are not authenticated yet");
            }
        }
    }

    private static boolean run(IOThrowable func) {
        try {
            return func.run();
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    @FunctionalInterface
    private interface IOThrowable {
        boolean run() throws IOException;
    }
}
