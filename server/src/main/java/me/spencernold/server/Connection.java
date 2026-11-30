package me.spencernold.server;

import java.security.PublicKey;

public record Connection(String username, Client client, PublicKey key) {
}
