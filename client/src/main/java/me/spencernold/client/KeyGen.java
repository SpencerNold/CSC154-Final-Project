package me.spencernold.client;

import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.PKCS8Generator;
import org.bouncycastle.openssl.jcajce.*;
import org.bouncycastle.operator.InputDecryptorProvider;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.OutputEncryptor;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;
import org.bouncycastle.pkcs.PKCSException;
import org.bouncycastle.util.io.pem.PemGenerationException;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.*;
import java.security.spec.RSAKeyGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

public class KeyGen {

    private static final String PRIVATE_KEY_PATH = "private.pem";
    private static final String PUBLIC_KEY_PATH = "public.pem";

    private static final BouncyCastleProvider PROVIDER = new BouncyCastleProvider();

    public static KeyPair genOrLoadPair(char[] pw) throws GeneralSecurityException, IOException {
        if (!Files.exists(Paths.get(PRIVATE_KEY_PATH)) || !Files.exists(Paths.get(PUBLIC_KEY_PATH))) {
            KeyPair pair = genRSAKeyPair();
            try {
                savePrivateKey(pair.getPrivate(), pw);
            } catch (OperatorCreationException e) {
                throw new GeneralSecurityException(e);
            }
            savePublicKey(pair.getPublic());
        } else {
            try {
                PrivateKey privateKey = loadPrivateKey(pw);
                PublicKey publicKey = loadPublicKey();
                return new KeyPair(publicKey, privateKey);
            } catch (PKCSException | OperatorCreationException e) {
                throw new GeneralSecurityException(e);
            }
        }
        return null;
    }

    private static PrivateKey loadPrivateKey(char[] pw) throws IOException, PKCSException, OperatorCreationException {
        Path path = Paths.get(PRIVATE_KEY_PATH);
        try (PEMParser parser = new PEMParser(Files.newBufferedReader(path))) {
            Object object = parser.readObject();
            if (!(object instanceof PKCS8EncryptedPrivateKeyInfo key))
                throw new IllegalArgumentException("Invalid encrypted private key file");
            InputDecryptorProvider decryptor = new JceOpenSSLPKCS8DecryptorProviderBuilder().setProvider(PROVIDER).build(pw);
            PrivateKeyInfo pki = key.decryptPrivateKeyInfo(decryptor);
            return new JcaPEMKeyConverter().setProvider(PROVIDER).getPrivateKey(pki);
        }
    }

    private static void savePrivateKey(PrivateKey key, char[] pw) throws IOException, OperatorCreationException {
        Path path = Paths.get(PRIVATE_KEY_PATH);
        OutputEncryptor encryptor = new JceOpenSSLPKCS8EncryptorBuilder(PKCS8Generator.AES_256_CBC).setProvider(PROVIDER).setRandom(new SecureRandom()).setPRF(PKCS8Generator.PRF_HMACSHA256).setIterationCount(600_000).setPassword(pw).build();
        JcaPKCS8Generator generator = new JcaPKCS8Generator(key, encryptor);
        try (JcaPEMWriter writer = new JcaPEMWriter(Files.newBufferedWriter(path))) {
            writer.writeObject(generator.generate());
        }
    }

    private static PublicKey loadPublicKey() throws IOException, GeneralSecurityException {
        String pem = Files.readString(Paths.get(PUBLIC_KEY_PATH));
        return RSA.fromPEM(pem);
    }

    private static void savePublicKey(PublicKey key) throws IOException {
        String pem = RSA.toPEM(key);
        Files.writeString(Paths.get(PUBLIC_KEY_PATH), pem);
    }

    private static KeyPair genRSAKeyPair() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(new RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4), new SecureRandom());
        return generator.generateKeyPair();
    }
}
