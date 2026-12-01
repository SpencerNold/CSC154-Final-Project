plugins {
    java
}

group = "me.spencernold"
version = "1.0-SNAPSHOT"

tasks.register("runAll") {
    group = "application"
    description = "Runs both the client and server in a terminal."
    dependsOn(":server:classes", ":client:classes")
    doLast {
        fun launch(projectName: String, arg0: String) {
            val subproject = project(":$projectName")
            val mainClass = subproject.extensions.getByType<JavaApplication>().mainClass.get()
            val classpath = subproject.extensions.getByType<SourceSetContainer>().getByName("main").runtimeClasspath.asPath
            ProcessBuilder(
                "cmd.exe", "/c", "start", "\"$projectName\"",
                "cmd.exe", "/k",
                "java", "-cp", "\"$classpath\"", mainClass, arg0
            ).directory(subproject.projectDir).start().waitFor()
        }
        val count = providers.gradleProperty("count").map { it.toInt() }.orElse(3)
        val evil = providers.gradleProperty("evil").orElse("none")
        launch("server", evil.get())
        Thread.sleep(1000)
        repeat(count.get()) {
            launch("client", "nothing!")
        }
    }
}