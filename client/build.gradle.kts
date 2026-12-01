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

dependencies {
    implementation(project(":crypto"))
}