# Running the Project
### What you will need:
1. This project was written for a Windows target, and the gradle runAll targets the Windows cmd.exe. It was written in Windows 10.
2. Java 21 is the minimum supported version, and must be installed, and be targeted in the `PATH` and `JAVA_HOME` variables for gradle to be able to find.
### How to run:
1. In Windows Powershell, have the project directory selected.
2. Run the command `.\gradlew runAll`
3. By default, this will run a gradle task that runs the server and 3 clients.
4. To change the amount of clients run at once, change the command to `.\gradlew runAll -Pcount=4` (4 clients for example).
5. To run test modes, adding a `-Pevil=mode` modifier to the command, `.\gradlew runAll -Pcount=0 =Pevil=none` (0 clients, just the server, none for the evil mode).
6. Test modes for the evil mode are: `none` (server as it should be), `ciphertext` (modifies ciphertext of messages), `number` (modifies message number), `wrong-client` (spoofs the recipient and sends), and `replay` (replays the message).