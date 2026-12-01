plugins {
    java
}

java {
    version = JavaVersion.VERSION_21
}

dependencies {
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
    implementation("org.bouncycastle:bcpkix-jdk18on:1.87")
}
