package me.spencernold.server;

public enum EvilMode {

    NONE, CIPHERTEXT, NUMBER, WRONG_CLIENT, REPLAY;

    public static EvilMode parse(String mode) {
        try {
            return valueOf(mode.toUpperCase().replace("-", "_"));
        } catch (Exception e) {
            return NONE;
        }
    }
}
