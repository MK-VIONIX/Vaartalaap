#include <iostream>
#include <thread>
#include <mutex>
#include <cstring>

#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>

using namespace std;

const int port = 8080;
const int buffer_size = 1024;

int client_sockets[2] = {-1, -1};

mutex cout_mutex;

void forward_message(int sender_index, const char* buffer, int length)
{
    int receiver_index = 1 - sender_index;

    if (client_sockets[receiver_index] != -1)
    {
        send(client_sockets[receiver_index], buffer, length, 0);
    }
}

void handle_client(int client_index)
{
    char buffer[buffer_size];

    while (true)
    {
        memset(buffer, 0, sizeof(buffer));

        int bytes_received =
            recv(client_sockets[client_index],
                 buffer,
                 buffer_size,
                 0);

        if (bytes_received <= 0)
        {
            {
                lock_guard<mutex> lock(cout_mutex);

                cout << "Client "
                     << client_index + 1
                     << " disconnected."
                     << endl;
            }

            close(client_sockets[client_index]);
            client_sockets[client_index] = -1;

            break;
        }

        string encrypted_message(buffer, bytes_received);

        {
            lock_guard<mutex> lock(cout_mutex);

            cout << "Client "
                 << client_index + 1
                 << " : "
                 << encrypted_message
                 << endl;
        }

        forward_message(client_index,
                        buffer,
                        bytes_received);
    }
}

int main()
{
    int server_socket =
        socket(AF_INET,
               SOCK_STREAM,
               0);

    if (server_socket == -1)
    {
        cerr << "Failed to create socket." << endl;
        return 1;
    }

    int option = 1;

    setsockopt(server_socket,
               SOL_SOCKET,
               SO_REUSEADDR,
               &option,
               sizeof(option));

    sockaddr_in server_address;

    server_address.sin_family = AF_INET;
    server_address.sin_port = htons(port);
    server_address.sin_addr.s_addr = INADDR_ANY;

    if (bind(server_socket,
             (sockaddr*)&server_address,
             sizeof(server_address)) < 0)
    {
        cerr << "Bind failed." << endl;

        close(server_socket);

        return 1;
    }

    if (listen(server_socket, 2) < 0)
    {
        cerr << "Listen failed." << endl;

        close(server_socket);

        return 1;
    }

   
    cout << "Server started successfully." << endl;
    cout << "Listening on port " << port << endl;
    

    cout << "Waiting for Client 1..." << endl;

    client_sockets[0] =
        accept(server_socket,
               nullptr,
               nullptr);

    if (client_sockets[0] < 0)
    {
        cerr << "Failed to accept Client 1." << endl;

        close(server_socket);

        return 1;
    }

    cout << "Client 1 connected." << endl;

    cout << "Waiting for Client 2..." << endl;

    client_sockets[1] =
        accept(server_socket,
               nullptr,
               nullptr);

    if (client_sockets[1] < 0)
    {
        cerr << "Failed to accept Client 2." << endl;

        close(client_sockets[0]);
        close(server_socket);

        return 1;
    }

    cout << "Client 2 connected." << endl;

    cout << endl;
   
    cout << "Both clients connected." << endl;
    cout << "Chat session started." << endl;
    
    cout << endl;


    thread client_1_thread(handle_client, 0);
    thread client_2_thread(handle_client, 1);

    client_1_thread.join();
    client_2_thread.join();

    close(server_socket);

    cout << "Server shutting down." << endl;

    return 0;
}
