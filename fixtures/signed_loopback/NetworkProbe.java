package com.example.netfixture;

import java.io.IOException;
import java.net.Socket;

public final class NetworkProbe {
    private NetworkProbe() {}

    public static int exchange() throws IOException {
        Socket socket = new Socket("127.0.0.1", 4242);
        socket.getOutputStream().write(37);
        int result = socket.getInputStream().read();
        socket.close();
        return result;
    }
}
