/* A structure that is never defined, a typedef of it, and a structure ending in a zero-length array. */
struct placeholder;
typedef struct placeholder placeholder_t;
struct packet {
    int count;
    char data[0];
};

struct placeholder *opaque_handle;
placeholder_t *aliased_handle;
struct packet *current_packet;

int main(void)
{
    static int storage[2] = {3, 0x636261};
    current_packet = (struct packet *)storage;
    opaque_handle = (struct placeholder *)storage;
    aliased_handle = opaque_handle;
    return current_packet->count == 3 && current_packet->data[0] == 'a' ? 0 : 1;
}
