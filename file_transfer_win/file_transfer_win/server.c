#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <errno.h>
#include <pthread.h>
#include <time.h>

#ifdef _WIN32
#include <winsock2.h>
#define close closesocket
#define ftell _ftelli64
#define fseek _fseeki64
#define sleep(seconds) Sleep((seconds) * 1000)
#else
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>
#endif

#define PORT 8080
#define BUFFER_SIZE 1048576 // 1 MB (giảm từ 4 MB để thử nghiệm)
#define CHALLENGE_SIZE 32
#define MAX_CLIENTS 10
#define MAX_READ_RETRIES 5

pthread_mutex_t log_mutex = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    SSL *ssl;
    char *hmac_key;
} ClientArgs;

void log_event(const char *message) {
    pthread_mutex_lock(&log_mutex);
    FILE *log = fopen("server.log", "a");
    if (log) {
        fprintf(log, "%s\n", message);
        fclose(log);
    }
    pthread_mutex_unlock(&log_mutex);
}

const char* detect_os() {
#ifdef __linux__
    return "Linux";
#elif defined(__APPLE__)
    return "macOS";
#elif defined(_WIN32)
    return "Windows";
#else
    return "Unknown";
#endif
}

int file_exists(const char *filename) {
    FILE *file = fopen(filename, "r");
    if (file) {
        fclose(file);
        return 1;
    }
    return 0;
}

void create_ssl_cert() {
    if (file_exists("server.crt") && file_exists("server.key")) {
        log_event("Chung chi SSL da ton tai.");
        return;
    }
    log_event("Tao chung chi SSL tu ky...");
#ifdef _WIN32
    const char *cmd = "openssl req -x509 -newkey rsa:2048 -keyout server.key -out server.crt -days 365 -nodes -subj \"/C=US/ST=State/L=City/O=Organization/CN=localhost\" > nul 2>&1";
#else
    const char *cmd = "openssl req -x509 -newkey rsa:2048 -keyout server.key -out server.crt -days 365 -nodes -subj \"/C=US/ST=State/L=City/O=Organization/CN=localhost\" > /dev/null 2>&1";
#endif
    if (system("openssl version > nul 2>&1") != 0) {
        log_event("Loi: OpenSSL khong duoc cai dat hoac khong tim thay trong PATH.");
        exit(1);
    }
    int result = system(cmd);
    if (result == 0) {
        log_event("Tao chung chi SSL thanh cong.");
    } else {
        char err_msg[256];
        snprintf(err_msg, sizeof(err_msg), "Loi khi tao chung chi SSL. Ma loi: %d.", result);
        log_event(err_msg);
        exit(1);
    }
}

int check_port() {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return 0;
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_addr.s_addr = INADDR_ANY, .sin_port = htons(PORT) };
    int result = bind(sock, (struct sockaddr *)&addr, sizeof(addr));
    close(sock);
    return result == 0 ? 1 : 0;
}

char* read_hmac_key(const char *config_file) {
    FILE *file = fopen(config_file, "r");
    if (!file) {
        log_event("Khong the mo file cau hinh");
        exit(1);
    }
    char *key = malloc(256);
    if (fgets(key, 256, file) == NULL) {
        log_event("Khong the doc khoa HMAC");
        exit(1);
    }
    key[strcspn(key, "\n")] = 0;
    fclose(file);
    return key;
}

void generate_challenge(unsigned char *challenge, size_t size) {
    if (RAND_bytes(challenge, size) != 1) {
        log_event("Loi tao chuoi thu thach ngau nhien");
        exit(1);
    }
}

void compute_hmac(const unsigned char *data, size_t data_len, const char *key, char *hmac) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    size_t digest_len;
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(mac);
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_utf8_string("digest", (char *)"SHA256", 0);
    params[1] = OSSL_PARAM_construct_end();
    EVP_MAC_init(ctx, (unsigned char *)key, strlen(key), params);
    EVP_MAC_update(ctx, data, data_len);
    EVP_MAC_final(ctx, digest, &digest_len, sizeof(digest));
    for (size_t i = 0; i < digest_len; i++) {
        sprintf(hmac + 2 * i, "%02x", digest[i]);
    }
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
}

void compute_file_hash(const char *filename, char *hash) {
    FILE *file = fopen(filename, "rb");
    if (!file) {
        log_event("Khong the mo tep de tinh hash");
        return;
    }
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    const EVP_MD *md = EVP_sha256();
    EVP_DigestInit_ex(mdctx, md, NULL);
    unsigned char buffer[BUFFER_SIZE];
    size_t bytes_read;
    while ((bytes_read = fread(buffer, 1, BUFFER_SIZE, file)) > 0) {
        EVP_DigestUpdate(mdctx, buffer, bytes_read);
    }
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len;
    EVP_DigestFinal_ex(mdctx, digest, &digest_len);
    EVP_MD_CTX_free(mdctx);
    fclose(file);
    for (unsigned int i = 0; i < digest_len; i++) {
        sprintf(hash + 2 * i, "%02x", digest[i]);
    }
}

int check_offset(const char *filename, long long offset) {
    if (!file_exists(filename)) {
        if (offset != 0) {
            log_event("Offset khong hop le: file khong ton tai");
            return 0;
        }
        return 1;
    }
    FILE *file = fopen(filename, "rb");
    fseek(file, 0, SEEK_END);
    long long filesize = ftell(file);
    fclose(file);
    if (offset > filesize) {
        log_event("Offset lon hon kich thuoc file");
        return 0;
    }
    return 1;
}

int receive_file(SSL *ssl, const char *filename, long long filesize, long long offset) {
    if (!check_offset(filename, offset)) {
        SSL_write(ssl, "OFFSET_ERROR", 13);
        return -1;
    }
    FILE *file = fopen(filename, offset == 0 ? "wb" : "ab");
    if (!file) {
        log_event("Khong the tao/mo tep");
        SSL_write(ssl, "FILE_ERROR", 11);
        return -1;
    }
    // Gửi xác nhận kích thước tệp
    if (SSL_write(ssl, "SIZE_OK", 8) != 8) {
        log_event("Loi gui xac nhan kich thuoc tep");
        fclose(file);
        return -1;
    }
    // Tối ưu socket
    int sock = SSL_get_fd(ssl);
    int rcvbuf_size = 4 * 1024 * 1024;
    setsockopt(sock, SOL_SOCKET, SO_RCVBUF, (char *)&rcvbuf_size, sizeof(rcvbuf_size));
    int nodelay = 1;
    setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, (char *)&nodelay, sizeof(nodelay));
    char *buffer = malloc(BUFFER_SIZE);
    long long total_received = offset;
    char progress_bar[51];
    memset(progress_bar, ' ', 50);
    progress_bar[50] = '\0';
    struct timespec start_time, last_time;
    clock_gettime(CLOCK_MONOTONIC, &start_time);
    last_time = start_time;
    long long bytes_since_last = 0;
    double speed_mbps = 0.0;
    float last_progress = -1.0;
    char log_msg[256];
    while (total_received < filesize + offset) {
        int bytes_to_receive = BUFFER_SIZE;
        if (filesize + offset - total_received < BUFFER_SIZE) {
            bytes_to_receive = (int)(filesize + offset - total_received);
        }
        int total_received_in_chunk = 0;
        int retries = 0;
        while (total_received_in_chunk < bytes_to_receive && retries < MAX_READ_RETRIES) {
            int bytes_received = SSL_read(ssl, buffer + total_received_in_chunk, bytes_to_receive - total_received_in_chunk);
            if (bytes_received <= 0) {
                snprintf(log_msg, sizeof(log_msg), "Loi nhan du lieu, bytes_received=%d, lan thu %d", bytes_received, retries + 1);
                log_event(log_msg);
                retries++;
                sleep(1);
                continue;
            }
            total_received_in_chunk += bytes_received;
            snprintf(log_msg, sizeof(log_msg), "Nhan %d/%d bytes tai offset %lld", bytes_received, bytes_to_receive, total_received);
            log_event(log_msg);
        }

        if (total_received_in_chunk != bytes_to_receive) {
            snprintf(log_msg, sizeof(log_msg), "Khong nhan du du lieu: chi nhan %d/%d bytes tai offset %lld", total_received_in_chunk, bytes_to_receive, total_received);
            log_event(log_msg);
            free(buffer);
            fclose(file);
            return -1;
        }

        if (fwrite(buffer, 1, total_received_in_chunk, file) != (size_t)total_received_in_chunk) {
            log_event("Loi ghi du lieu vao tep");
            free(buffer);
            fclose(file);
            return -1;
        }
        total_received += total_received_in_chunk;
        bytes_since_last += total_received_in_chunk;
        struct timespec current_time;
        clock_gettime(CLOCK_MONOTONIC, &current_time);
        double elapsed = (current_time.tv_sec - last_time.tv_sec) + 
                         (current_time.tv_nsec - last_time.tv_nsec) / 1e9;
        float progress = (float)total_received / (filesize + offset);
        if (elapsed >= 2.0 || progress >= last_progress + 0.01) {
            speed_mbps = (bytes_since_last * 8.0) / (1024.0 * 1024.0) / (elapsed > 0 ? elapsed : 1.0);
            bytes_since_last = 0;
            last_time = current_time;
            last_progress = progress;
            int bar_width = (int)(progress * 50);
            memset(progress_bar, '=', bar_width);
            printf("\rNhan tep %s: [%s] %.2f%% (%lld/%lld bytes) - Toc do: %.2f Mbps", 
                   filename, progress_bar, progress * 100, total_received, filesize + offset, speed_mbps);
            fflush(stdout);
        }
    }
    free(buffer);
    fclose(file);
    // Kiểm tra kích thước tệp sau khi nhận
    FILE *check_file = fopen(filename, "rb");
    fseek(check_file, 0, SEEK_END);
    long long actual_size = ftell(check_file);
    fclose(check_file);
    if (actual_size != filesize + offset) {
        snprintf(log_msg, sizeof(log_msg), "Kich thuoc tep nhan duoc khong khop: thuc te=%lld, mong doi=%lld", actual_size, filesize + offset);
        log_event(log_msg);
        return -1;
    }
    struct timespec end_time;
    clock_gettime(CLOCK_MONOTONIC, &end_time);
    double total_time = (end_time.tv_sec - start_time.tv_sec) + 
                        (end_time.tv_nsec - start_time.tv_nsec) / 1e9;
    snprintf(log_msg, sizeof(log_msg), "Hoan tat nhan tep, kich thuoc: %lld bytes, thoi gian: %.2f giay", total_received, total_time);
    log_event(log_msg);
    printf("\nTong thoi gian: %.2f giay\n", total_time);
    const char *ext = strrchr(filename, '.');
    if (ext && strcmp(ext, ".zip") == 0) {
        log_event("Nhan duoc tep zip");
    }
    char received_hash[65];
    if (SSL_read(ssl, received_hash, 64) != 64) {
        log_event("Loi nhan hash");
        return -1;
    }
    received_hash[64] = '\0';
    char computed_hash[65];
    compute_file_hash(filename, computed_hash);
    if (strcmp(received_hash, computed_hash) == 0) {
        log_event("Hash khop, tep toan ven.");
        printf("Xac nhan: Tep da duoc nhan thanh cong va toan ven\n");
        SSL_write(ssl, "HASH_OK", 8);
    } else {
        snprintf(log_msg, sizeof(log_msg), "Hash khong khop, nhan: %s, tinh: %s", received_hash, computed_hash);
        log_event(log_msg);
        printf("Canh bao: Tep nhan co the bi loi - hash khong khop\n");
        SSL_write(ssl, "HASH_FAIL", 10);
        return -1;
    }
    return 0;
}

void* handle_client_thread(void *args) {
    ClientArgs *client_args = (ClientArgs *)args;
    SSL *ssl = client_args->ssl;
    char *hmac_key = client_args->hmac_key;
    char log_msg[256];

    // Xác thực HMAC một lần duy nhất cho client
    unsigned char challenge[CHALLENGE_SIZE];
    generate_challenge(challenge, CHALLENGE_SIZE);
    snprintf(log_msg, sizeof(log_msg), "Gui challenge");
    log_event(log_msg);
    if (SSL_write(ssl, challenge, CHALLENGE_SIZE) != CHALLENGE_SIZE) {
        log_event("Loi gui challenge");
        SSL_shutdown(ssl);
        SSL_free(ssl);
        free(client_args);
        return NULL;
    }
    char received_hmac[65];
    if (SSL_read(ssl, received_hmac, 64) != 64) {
        log_event("Loi nhan HMAC");
        SSL_shutdown(ssl);
        SSL_free(ssl);
        free(client_args);
        return NULL;
    }
    received_hmac[64] = '\0';
    snprintf(log_msg, sizeof(log_msg), "Nhan HMAC: %s", received_hmac);
    log_event(log_msg);
    char expected_hmac[65];
    compute_hmac(challenge, CHALLENGE_SIZE, hmac_key, expected_hmac);
    snprintf(log_msg, sizeof(log_msg), "HMAC mong doi: %s", expected_hmac);
    log_event(log_msg);
    if (strcmp(received_hmac, expected_hmac) == 0) {
        if (SSL_write(ssl, "OK", 3) != 3) {
            log_event("Loi gui xac nhan HMAC");
            SSL_shutdown(ssl);
            SSL_free(ssl);
            free(client_args);
            return NULL;
        }
    } else {
        SSL_write(ssl, "FAIL", 5);
        log_event("Xac thuc HMAC that bai");
        SSL_shutdown(ssl);
        SSL_free(ssl);
        free(client_args);
        return NULL;
    }

    // Vòng lặp để tiếp tục nhận các tệp từ cùng một client
    int client_disconnected = 0;
    while (!client_disconnected) {
        // Nhận tên tệp
        char filename[256];
        int bytes_read = SSL_read(ssl, filename, sizeof(filename));
        if (bytes_read <= 0) {
            snprintf(log_msg, sizeof(log_msg), "Client ngat ket noi hoac loi khi nhan ten tep: %d", bytes_read);
            log_event(log_msg);
            client_disconnected = 1;
            break;
        }
        filename[bytes_read] = '\0'; // Đảm bảo chuỗi kết thúc

        // Nhận offset
        long long offset;
        bytes_read = SSL_read(ssl, &offset, sizeof(offset));
        if (bytes_read != sizeof(offset)) {
            snprintf(log_msg, sizeof(log_msg), "Client ngat ket noi hoac loi khi nhan offset: %d", bytes_read);
            log_event(log_msg);
            client_disconnected = 1;
            break;
        }

        // Nhận kích thước tệp
        long long filesize;
        bytes_read = SSL_read(ssl, &filesize, sizeof(filesize));
        if (bytes_read != sizeof(filesize)) {
            snprintf(log_msg, sizeof(log_msg), "Client ngat ket noi hoac loi khi nhan kich thuoc tep: %d", bytes_read);
            log_event(log_msg);
            client_disconnected = 1;
            break;
        }

        snprintf(log_msg, sizeof(log_msg), "Nhan thong tin tep: %s, kich thuoc: %lld, offset: %lld", filename, filesize, offset);
        log_event(log_msg);

        // Nhận tệp
        if (receive_file(ssl, filename, filesize, offset) != 0) {
            snprintf(log_msg, sizeof(log_msg), "Nhan tep %s that bai", filename);
            log_event(log_msg);
            client_disconnected = 1; // Dừng nếu có lỗi nghiêm trọng
            break;
        }

        snprintf(log_msg, sizeof(log_msg), "Da nhan xong tep %s, tiep tuc lang nghe tu client...", filename);
        log_event(log_msg);
    }

    // Đóng kết nối khi client ngắt hoặc có lỗi
    snprintf(log_msg, sizeof(log_msg), "Ket thuc ket noi voi client");
    log_event(log_msg);
    SSL_shutdown(ssl);
    SSL_free(ssl);
    free(client_args);
    return NULL;
}

int main() {
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        log_event("Loi khoi tao Winsock");
        return 1;
    }
#endif
    char os_msg[64];
    snprintf(os_msg, sizeof(os_msg), "Khoi dong server tren %s", detect_os());
    log_event(os_msg);
    create_ssl_cert();
    if (!check_port()) {
        log_event("Cong 8080 khong kha dung.");
        printf("Cong 8080 khong kha dung. Mo cong bang:\n");
        printf("- Linux: sudo ufw allow 8080\n");
        printf("- Windows: netsh advfirewall firewall add rule name='Open Port 8080' dir=in action=allow protocol=TCP localport=8080\n");
        printf("- macOS: Cau hinh pfctl hoac tat tuong lua\n");
        exit(1);
    }
    char *hmac_key = read_hmac_key("config.txt");
    SSL_load_error_strings();
    OpenSSL_add_ssl_algorithms();
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) {
        log_event("Khong the tao SSL_CTX");
        exit(1);
    }
    if (SSL_CTX_use_certificate_file(ctx, "server.crt", SSL_FILETYPE_PEM) <= 0 ||
        SSL_CTX_use_PrivateKey_file(ctx, "server.key", SSL_FILETYPE_PEM) <= 0) {
        log_event("Loi tai chung chi hoac khoa rieng");
        exit(1);
    }
    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) {
        log_event("Loi tao socket");
        exit(1);
    }
    struct sockaddr_in address = { .sin_family = AF_INET, .sin_addr.s_addr = INADDR_ANY, .sin_port = htons(PORT) };
    if (bind(server_fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
        log_event("Loi bind cong");
        exit(1);
    }
    if (listen(server_fd, MAX_CLIENTS) < 0) {
        log_event("Loi listen");
        exit(1);
    }
    printf("Server dang chay tren cong %d, ho tro toi da %d ket noi dong thoi...\n", PORT, MAX_CLIENTS);
    while (1) {
        int new_socket = accept(server_fd, NULL, NULL);
        if (new_socket < 0) {
            log_event("Loi accept");
            continue;
        }
        SSL *ssl = SSL_new(ctx);
        SSL_set_fd(ssl, new_socket);
        if (SSL_accept(ssl) <= 0) {
            log_event("SSL chap nhan that bai");
            SSL_free(ssl);
            close(new_socket);
            continue;
        }
        ClientArgs *args = malloc(sizeof(ClientArgs));
        args->ssl = ssl;
        args->hmac_key = hmac_key;
        pthread_t thread;
        if (pthread_create(&thread, NULL, handle_client_thread, args) != 0) {
            log_event("Loi tao thread cho client");
            SSL_free(ssl);
            close(new_socket);
            free(args);
            continue;
        }
        pthread_detach(thread);
    }
    close(server_fd);
    SSL_CTX_free(ctx);
#ifdef _WIN32
    WSACleanup();
#endif
    log_event("Server ket thuc.");
    free(hmac_key);
    return 0;
}