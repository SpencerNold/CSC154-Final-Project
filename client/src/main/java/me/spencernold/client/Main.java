package me.spencernold.client;

import java.io.Console;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.util.Arrays;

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
            pair = KeyGen.genOrLoadPair(password);
        } catch (GeneralSecurityException e) {
            System.err.println("Key gen or load error: " + e.getMessage());
        } catch (IOException e) {
            System.err.println("File I/O issue: " + e.getMessage());
        }
        if (pair == null) {
            Arrays.fill(password, '\0');
            return;
        }
        System.out.println("Opening client connection...");
        try {
            Client client = new Client("localhost", 8192);
            client.send("Hello world!".getBytes(StandardCharsets.UTF_8));
            client.listen(bytes -> {
                System.out.println("Got: " + new String(bytes));
            });
            client.close();
        } catch (IOException e) {
            System.err.println("Connection failed: " + e.getMessage());
        }
        Arrays.fill(password, '\0');
    }
}
