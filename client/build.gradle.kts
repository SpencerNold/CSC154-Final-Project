plugins {
    java
    application
}

java {
    version = JavaVersion.VERSION_21
}

application {
    mainClass = "me.spencernold.client.Main"
}

repositories {
    mavenCentral()
}

dependencies {
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
    implementation("org.bouncycastle:bcpkix-jdk18on:1.87")
}