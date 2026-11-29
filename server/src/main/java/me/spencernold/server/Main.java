package me.spencernold.server;

import java.io.IOException;

public class Main {

    public static void main(String[] args) {
        try {
            Server server = new Server(8192);
            server.listen();
        } catch (IOException e) {
            System.out.println("Internal Server Error: " + e.getMessage());
        }

    }
}
