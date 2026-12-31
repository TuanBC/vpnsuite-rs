// Stands in for wintun.dll where there is no Windows: packets travel over a local
// UDP socket to the test instead of a network adapter. It says nothing about the
// real driver.
//
//   x86_64-w64-mingw32-gcc -shared -O2 -o wintun.dll fake-wintun.c -lws2_32
#include <winsock2.h>
#include <stdlib.h>

#define API __declspec(dllexport)
#define SLOTS 256

typedef struct
{
    DWORD size;
    BYTE data[65535];
} Packet;

static SOCKET sock = INVALID_SOCKET;
static HANDLE arrived;
static CRITICAL_SECTION lock;
static Packet ring[SLOTS];
static unsigned head, tail;

static DWORD WINAPI receiver(LPVOID unused)
{
    static BYTE data[65535];
    for (;;)
    {
        const int size = recv(sock, (char *)data, sizeof data, 0);
        if (size <= 0)
            continue;
        EnterCriticalSection(&lock);
        if (tail - head < SLOTS)
        {
            ring[tail % SLOTS].size = size;
            memcpy(ring[tail % SLOTS].data, data, size);
            ++tail;
        }
        LeaveCriticalSection(&lock);
        SetEvent(arrived);
    }
    return 0;
}

API void *WINAPI WintunCreateAdapter(LPCWSTR name, LPCWSTR kind, const GUID *id)
{
    static int adapter;
    return &adapter;
}
API void *WINAPI WintunOpenAdapter(LPCWSTR name)
{
    return WintunCreateAdapter(name, NULL, NULL);
}
API void WINAPI WintunCloseAdapter(void *adapter)
{
}
API BOOL WINAPI WintunDeleteDriver(void)
{
    return TRUE;
}
API void *WINAPI WintunStartSession(void *adapter, DWORD capacity)
{
    static int session;
    const char *port = getenv("FAKE_WINTUN_PORT");
    struct sockaddr_in to = {.sin_family = AF_INET};
    WSADATA wsa;
    if (!port)
        port = "9"; // nobody listens; packets are lost
    if (WSAStartup(MAKEWORD(2, 2), &wsa))
        return NULL;
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    to.sin_port = htons((u_short)atoi(port));
    sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (connect(sock, (struct sockaddr *)&to, sizeof to))
        return NULL;
    send(sock, "hello", 5, 0); // tells the test our port
    InitializeCriticalSection(&lock);
    arrived = CreateEventW(NULL, FALSE, FALSE, NULL);
    CreateThread(NULL, 0, receiver, NULL, 0, NULL);
    return &session;
}
API HANDLE WINAPI WintunGetReadWaitEvent(void *session)
{
    return arrived;
}
API BYTE *WINAPI WintunReceivePacket(void *session, DWORD *size)
{
    BYTE *data = NULL;
    EnterCriticalSection(&lock);
    if (head != tail)
    {
        *size = ring[head % SLOTS].size;
        data = ring[head % SLOTS].data;
    }
    LeaveCriticalSection(&lock);
    if (!data)
        SetLastError(ERROR_NO_MORE_ITEMS);
    return data;
}
API void WINAPI WintunReleaseReceivePacket(void *session, const BYTE *packet)
{
    EnterCriticalSection(&lock);
    ++head;
    LeaveCriticalSection(&lock);
}
API BYTE *WINAPI WintunAllocateSendPacket(void *session, DWORD size)
{
    DWORD *packet = malloc(sizeof *packet + size);
    *packet = size;
    return (BYTE *)(packet + 1);
}
API void WINAPI WintunSendPacket(void *session, const BYTE *packet)
{
    DWORD *whole = (DWORD *)packet - 1;
    send(sock, (const char *)packet, *whole, 0);
    free(whole);
}
