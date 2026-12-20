package com.example.httpfixture;

import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;

/** Owned wire fixture; 4242 is a guest capability selector, not the host port. */
public final class HttpProbe {
    private HttpProbe() {}

    public static int exchange() throws IOException {
        Socket socket = new Socket("127.0.0.1", 4242);
        // GET /probe HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n
        byte[] request = {
            71, 69, 84, 32, 47, 112, 114, 111, 98, 101, 32, 72,
            84, 84, 80, 47, 49, 46, 48, 13, 10, 72, 111, 115,
            116, 58, 32, 49, 50, 55, 46, 48, 46, 48, 46, 49,
            13, 10, 13, 10
        };
        socket.getOutputStream().write(request);
        socket.shutdownOutput();

        InputStream input = socket.getInputStream();
        // HTTP/1.0 200 OK\r\nContent-Length: 1\r\n\r\n
        byte[] header = {
            72, 84, 84, 80, 47, 49, 46, 48, 32, 50, 48, 48,
            32, 79, 75, 13, 10, 67, 111, 110, 116, 101, 110, 116,
            45, 76, 101, 110, 103, 116, 104, 58, 32, 49, 13, 10,
            13, 10
        };
        int cursor = 0;
        while (cursor < header.length && input.read() == header[cursor]) {
            cursor += 1;
        }
        int marker = -1;
        if (cursor == header.length) {
            int body = input.read();
            if (input.read() == -1) {
                marker = body;
            }
        }
        socket.close();
        return marker;
    }
}