package me.spencernold.server;

import java.io.IOException;

public class Main {

    public static EvilMode evilMode;

    public static void main(String[] args) {
        try {
            evilMode = args.length == 1 ? EvilMode.parse(args[0]) : EvilMode.NONE;
            System.out.println("Server is running in evilMode mode: " + evilMode);
            Server server = new Server(8192);
            server.listen();
        } catch (IOException e) {
            System.out.println("Internal Server Error: " + e.getMessage());
        }
    }
}
