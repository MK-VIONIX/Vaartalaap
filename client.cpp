#include <iostream>
#include <thread>
#include <string>
#include <cstring>

#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include "aes.h"

using namespace std;

const char* server_ip = "127.0.0.1";
const int port = 8080;
const int buffer_size = 1024;

int client_socket;

void send_messages()
{
    string message;

    while (true)
    {
        cout << "You : ";

        getline(cin, message);

        if (message == "exit")
        {
            close(client_socket);
            exit(0);
        }

        string encrypted_message = encrypt_aes_128(message, SHARED_AES_KEY);

        if (send(client_socket,
                 encrypted_message.c_str(),
                 encrypted_message.length(),
                 0) < 0)
        {
            cerr << "Failed to send message." << endl;
            break;
        }
    }
}

void receive_messages()
{
    char buffer[buffer_size];

    while (true)
    {
        memset(buffer, 0, sizeof(buffer));

        int bytes_received =
            recv(client_socket,
                 buffer,
                 buffer_size,
                 0);

        if (bytes_received <= 0)
        {
            cout << "\nDisconnected from server." << endl;

            close(client_socket);

            exit(0);
        }

        string encrypted_message(buffer, bytes_received);
        string decrypted_message = decrypt_aes_128(encrypted_message, SHARED_AES_KEY);

        cout << "\nFriend : "
             << decrypted_message
             << endl;
    }
}

int main(int argc, char* argv[])
{
    if (argc > 1)
    {
        server_ip = argv[1];
    }

    client_socket =
        socket(AF_INET,
               SOCK_STREAM,
               0);

    if (client_socket == -1)
    {
        cerr << "Failed to create socket." << endl;
        return 1;
    }

    sockaddr_in server_address;

    server_address.sin_family = AF_INET;
    server_address.sin_port = htons(port);

    inet_pton(AF_INET,
              server_ip,
              &server_address.sin_addr);

    cout << "Connecting to server at " << server_ip << ":" << port << "..." << endl;

    if (connect(client_socket,
                (sockaddr*)&server_address,
                sizeof(server_address)) < 0)
    {
        cerr << "Failed to connect to server." << endl;

        close(client_socket);

        return 1;
    }

    
    cout << "Connected to server." << endl;
    cout << "Type 'exit' to quit." << endl;
   

    thread sender_thread(send_messages);
    thread receiver_thread(receive_messages);

    sender_thread.join();
    receiver_thread.join();

    close(client_socket);

    return 0;
}
