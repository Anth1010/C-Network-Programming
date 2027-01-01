#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/ssl.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <sys/stat.h>
#include <libgen.h>
#include <dirent.h>
#include <time.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <direct.h>
#define getcwd _getcwd
#define close closesocket
#define sleep(seconds) Sleep((seconds) * 1000)
#define ftell _ftelli64
#define fseek _fseeki64
#else
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>
#endif

#define PORT 8080
#define BUFFER_SIZE 1048576 // 1 MB (giảm từ 4 MB để thử nghiệm)
#define MAX_RETRIES 3
#define RETRY_DELAY 2
#define MAX_WRITE_RETRIES 5

void log_event(const char *message) {
    FILE *log = fopen("client.log", "a");
    if (log) {
        fprintf(log, "%s\n", message);
        fclose(log);
    }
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

int path_exists(const char *path) {
    struct stat statbuf;
    return stat(path, &statbuf) == 0;
}

int is_directory_empty(const char *path) {
    DIR *dir = opendir(path);
    if (!dir) return 1;
    struct dirent *entry;
    int has_files = 0;
    while ((entry = readdir(dir))) {
        if (strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0) {
            has_files = 1;
            break;
        }
    }
    closedir(dir);
    return !has_files;
}

void create_sample_file(const char *filename) {
    if (file_exists(filename)) {
        log_event("Tep da ton tai.");
        return;
    }
    log_event("Tao tep mau...");
    FILE *file = fopen(filename, "w");
    if (file) {
        fprintf(file, "This is a test file");
        fclose(file);
        log_event("Tao tep mau thanh cong.");
    } else {
        log_event("Loi khi tao tep mau.");
        exit(1);
    }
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
        free(key);
        exit(1);
    }
    key[strcspn(key, "\n")] = 0;
    fclose(file);
    return key;
}

void compute_hmac(const unsigned char *data, size_t data_len, const char *key, char *hmac) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len;
    HMAC(EVP_sha256(), key, strlen(key), data, data_len, digest, &digest_len);
    for (unsigned int i = 0; i < digest_len; i++) {
        sprintf(hmac + 2 * i, "%02x", digest[i]);
    }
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
    char buffer[BUFFER_SIZE];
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

int send_file(SSL *ssl, const char *filename, long long *offset) {
    FILE *file = fopen(filename, "rb");
    if (!file) {
        log_event("Khong the mo tep");
        return -1;
    }
    fseek(file, 0, SEEK_END);
    long long filesize = ftell(file);
    rewind(file);
    fseek(file, *offset, SEEK_SET);
    long long remaining = filesize - *offset;

    // Gửi kích thước tệp
    if (SSL_write(ssl, &remaining, sizeof(remaining)) != sizeof(remaining)) {
        log_event("Loi gui kich thuoc tep");
        fclose(file);
        return -1;
    }

    // Nhận xác nhận từ server
    char size_confirm[16];
    int bytes_read = SSL_read(ssl, size_confirm, sizeof(size_confirm));
    if (bytes_read <= 0 || strcmp(size_confirm, "SIZE_OK") != 0) {
        log_event("Khong nhan duoc xac nhan kich thuoc tep tu server");
        fclose(file);
        return -1;
    }

    // Tối ưu socket
    int sock = SSL_get_fd(ssl);
    int sndbuf_size = 4 * 1024 * 1024;
    setsockopt(sock, SOL_SOCKET, SO_SNDBUF, (char *)&sndbuf_size, sizeof(sndbuf_size));
    int nodelay = 1;
    setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, (char *)&nodelay, sizeof(nodelay));

    char *buffer = malloc(BUFFER_SIZE);
    size_t bytes_read_from_file;
    char log_msg[256];
    char progress_bar[51];
    memset(progress_bar, ' ', 50);
    progress_bar[50] = '\0';

    struct timespec start_time, last_time;
    clock_gettime(CLOCK_MONOTONIC, &start_time);
    last_time = start_time;
    long long bytes_since_last = 0;
    double speed_mbps = 0.0;
    float last_progress = -1.0;

    while (*offset < filesize) {
        bytes_read_from_file = fread(buffer, 1, BUFFER_SIZE, file);
        if (bytes_read_from_file <= 0) {
            snprintf(log_msg, sizeof(log_msg), "Loi doc tep tai offset %lld", *offset);
            log_event(log_msg);
            free(buffer);
            fclose(file);
            return -1;
        }

        size_t total_sent = 0;
        int retries = 0;
        while (total_sent < bytes_read_from_file && retries < MAX_WRITE_RETRIES) {
            int bytes_sent = SSL_write(ssl, buffer + total_sent, bytes_read_from_file - total_sent);
            if (bytes_sent <= 0) {
                snprintf(log_msg, sizeof(log_msg), "Loi gui du lieu, bytes_sent=%d, lan thu %d", bytes_sent, retries + 1);
                log_event(log_msg);
                retries++;
                sleep(1);
                continue;
            }
            total_sent += bytes_sent;
            snprintf(log_msg, sizeof(log_msg), "Gui %d/%zu bytes tai offset %lld", bytes_sent, bytes_read_from_file, *offset);
            log_event(log_msg);
        }

        if (total_sent != bytes_read_from_file) {
            snprintf(log_msg, sizeof(log_msg), "Khong gui du du lieu: chi gui %zu/%zu bytes tai offset %lld", total_sent, bytes_read_from_file, *offset);
            log_event(log_msg);
            free(buffer);
            fclose(file);
            return -1;
        }

        *offset += total_sent;
        bytes_since_last += total_sent;

        struct timespec current_time;
        clock_gettime(CLOCK_MONOTONIC, &current_time);
        double elapsed = (current_time.tv_sec - last_time.tv_sec) + 
                         (current_time.tv_nsec - last_time.tv_nsec) / 1e9;
        float progress = (float)(*offset) / filesize;

        if (elapsed >= 2.0 || progress >= last_progress + 0.01) {
            speed_mbps = (bytes_since_last * 8.0) / (1024.0 * 1024.0) / (elapsed > 0 ? elapsed : 1.0);
            bytes_since_last = 0;
            last_time = current_time;
            last_progress = progress;

            int bar_width = (int)(progress * 50);
            memset(progress_bar, '=', bar_width);
            printf("\rGui tep %s: [%s] %.2f%% (%lld/%lld bytes) - Toc do: %.2f Mbps", 
                   filename, progress_bar, progress * 100, *offset, filesize, speed_mbps);
            fflush(stdout);
        }
    }
    free(buffer);
    fclose(file);

    if (*offset != filesize) {
        snprintf(log_msg, sizeof(log_msg), "Loi: Chi gui duoc %lld/%lld bytes", *offset, filesize);
        log_event(log_msg);
        return -1;
    }

    struct timespec end_time;
    clock_gettime(CLOCK_MONOTONIC, &end_time);
    double total_time = (end_time.tv_sec - start_time.tv_sec) + 
                        (end_time.tv_nsec - start_time.tv_nsec) / 1e9;
    snprintf(log_msg, sizeof(log_msg), "Hoan tat gui tep, kich thuoc: %lld bytes, thoi gian: %.2f giay", *offset, total_time);
    log_event(log_msg);
    printf("\nTong thoi gian: %.2f giay\n", total_time);

    char hash[65];
    compute_file_hash(filename, hash);
    if (SSL_write(ssl, hash, 64) != 64) {
        log_event("Loi gui hash");
        return -1;
    }
    return 0;
}

int is_directory(const char *path) {
    struct stat statbuf;
    if (stat(path, &statbuf) != 0) return 0;
    return S_ISDIR(statbuf.st_mode);
}

int is_executable(const char *filename) {
    const char *ext = strrchr(filename, '.');
    if (!ext) return 0;
    return (strcmp(ext, ".exe") == 0 || strcmp(ext, ".bat") == 0);
}

#ifdef _WIN32
char* normalize_path(const char *path) {
    char *normalized = strdup(path);
    for (size_t i = 0; normalized[i]; i++) {
        if (normalized[i] == '\\') normalized[i] = '/';
    }
    return normalized;
}

char* get_absolute_path(const char *path) {
    char cwd[512];
    if (!getcwd(cwd, sizeof(cwd))) {
        log_event("Loi: Khong the lay thu muc lam viec hien tai");
        return NULL;
    }
    char *abs_path = malloc(strlen(cwd) + strlen(path) + 2);
    if (path[0] == '/' || (path[0] && path[1] == ':')) {
        strcpy(abs_path, path);
    } else {
        sprintf(abs_path, "%s/%s", cwd, path);
    }
    char *normalized = normalize_path(abs_path);
    free(abs_path);
    return normalized;
}
#else
#define normalize_path(path) strdup(path)
char* get_absolute_path(const char *path) {
    char cwd[512];
    if (!getcwd(cwd, sizeof(cwd))) {
        log_event("Loi: Khong the lay thu muc lam viec hien tai");
        return NULL;
    }
    char *abs_path = malloc(strlen(cwd) + strlen(path) + 2);
    if (path[0] == '/') {
        strcpy(abs_path, path);
    } else {
        sprintf(abs_path, "%s/%s", cwd, path);
    }
    return abs_path;
}
#endif

char* compress_file_or_folder(const char *input_path) {
    if (!path_exists(input_path)) {
        char log_msg[256];
        snprintf(log_msg, sizeof(log_msg), "Loi: Duong dan %s khong ton tai", input_path);
        log_event(log_msg);
        return NULL;
    }
    if (is_directory(input_path) && is_directory_empty(input_path)) {
        char log_msg[256];
        snprintf(log_msg, sizeof(log_msg), "Loi: Thu muc %s rong, khong the nen", input_path);
        log_event(log_msg);
        return NULL;
    }
    char *abs_input = get_absolute_path(input_path);
    if (!abs_input) {
        log_event("Loi: Khong the lay duong dan tuyet doi");
        return NULL;
    }
    char *zip_filename = malloc(strlen(input_path) + 5);
    sprintf(zip_filename, "%s.zip", input_path);
    char *abs_zip = get_absolute_path(zip_filename);
    if (!abs_zip) {
        log_event("Loi: Khong the lay duong dan tuyet doi cho file zip");
        free(zip_filename);
        free(abs_input);
        return NULL;
    }
    char cmd[512];
#ifdef _WIN32
    const char *zip_cmd = "zip";
    if (system("zip --version > nul 2>&1") != 0) {
        log_event("Loi: Cong cu zip khong duoc cai dat trong PATH.");
        free(zip_filename);
        free(abs_input);
        free(abs_zip);
        return NULL;
    }
    if (is_directory(input_path)) {
        snprintf(cmd, sizeof(cmd), "%s -r \"%s\" \"%s\" > client_zip.log 2>&1", zip_cmd, abs_zip, abs_input);
    } else if (is_executable(input_path)) {
        snprintf(cmd, sizeof(cmd), "%s \"%s\" \"%s\" > client_zip.log 2>&1", zip_cmd, abs_zip, abs_input);
    } else {
        free(zip_filename);
        free(abs_input);
        free(abs_zip);
        return strdup(input_path);
    }
#else
    if (is_directory(input_path)) {
        snprintf(cmd, sizeof(cmd), "zip -r %s %s > /dev/null 2>&1", abs_zip, abs_input);
    } else if (is_executable(input_path)) {
        snprintf(cmd, sizeof(cmd), "zip %s %s > /dev/null 2>&1", abs_zip, abs_input);
    } else {
        free(zip_filename);
        free(abs_input);
        free(abs_zip);
        return strdup(input_path);
    }
#endif
    char log_msg[512];
    snprintf(log_msg, sizeof(log_msg), "Thuc thi lenh nen: %s", cmd);
    log_event(log_msg);
    int result = system(cmd);
    free(abs_input);
    free(abs_zip);
    if (result != 0) {
        snprintf(log_msg, sizeof(log_msg), "Loi khi nen tep/thu muc %s, ma loi: %d", input_path, result);
        log_event(log_msg);
        free(zip_filename);
        return NULL;
    }
    log_event("Nen thanh cong");
    return zip_filename;
}

int main(int argc, char *argv[]) {
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        log_event("Loi khoi tao Winsock");
        return 1;
    }
#endif
    char *ip = argc > 1 ? argv[1] : "127.0.0.1";
    char *filename = argc > 2 ? argv[2] : "data.zip";
    int port = argc > 3 ? atoi(argv[3]) : PORT;
    char *config_file = "config.txt";
    char *hmac_key = read_hmac_key(config_file);
    char *transfer_filename = compress_file_or_folder(filename);
    if (!transfer_filename) {
        log_event("Loi khi chuan bi tep de gui");
        free(hmac_key);
        exit(1);
    }
    char os_msg[64];
    snprintf(os_msg, sizeof(os_msg), "Khoi dong client tren %s, ket noi toi %s:%d", detect_os(), ip, port);
    log_event(os_msg);
    create_sample_file(transfer_filename);
    SSL_load_error_strings();
    OpenSSL_add_ssl_algorithms();
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        log_event("Khong the tao SSL_CTX");
        free(hmac_key);
        free(transfer_filename);
        exit(1);
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    if (SSL_CTX_load_verify_locations(ctx, "server.crt", NULL) <= 0) {
        log_event("Loi tai chung chi server.crt");
        SSL_CTX_free(ctx);
        free(hmac_key);
        free(transfer_filename);
        exit(1);
    }
    SSL *ssl = SSL_new(ctx);
    int sock = -1;
    int retries = 0;
    while (retries < MAX_RETRIES) {
        sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock < 0) {
            log_event("Loi tao socket");
            SSL_free(ssl);
            SSL_CTX_free(ctx);
            free(hmac_key);
            free(transfer_filename);
            exit(1);
        }
        struct sockaddr_in serv_addr = { .sin_family = AF_INET, .sin_port = htons(port) };
        if (inet_pton(AF_INET, ip, &serv_addr.sin_addr) <= 0) {
            log_event("Loi dia chi IP");
            close(sock);
            SSL_free(ssl);
            SSL_CTX_free(ctx);
            free(hmac_key);
            free(transfer_filename);
            exit(1);
        }
        printf("Dang ket noi toi server %s:%d (lan thu %d/%d)...\n", ip, port, retries + 1, MAX_RETRIES);
        if (connect(sock, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) >= 0) {
            printf("Ket noi thanh cong!\n");
            break;
        }
        log_event("Ket noi that bai, thu lai...");
        close(sock);
        retries++;
        sleep(RETRY_DELAY);
    }
    if (retries >= MAX_RETRIES) {
        log_event("Het luot thu, khong the ket noi");
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        free(hmac_key);
        free(transfer_filename);
        exit(1);
    }
    SSL_set_fd(ssl, sock);
    printf("Dang thiet lap ket noi SSL...\n");
    if (SSL_connect(ssl) <= 0) {
        log_event("SSL ket noi that bai");
        close(sock);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        free(hmac_key);
        free(transfer_filename);
        exit(1);
    }
    printf("Ket noi SSL duoc thiet lap thanh cong\n");
    printf("Dang nhan challenge tu server...\n");
    unsigned char challenge[32];
    if (SSL_read(ssl, challenge, sizeof(challenge)) != sizeof(challenge)) {
        log_event("Loi nhan challenge");
        SSL_shutdown(ssl);
        close(sock);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        free(hmac_key);
        free(transfer_filename);
        exit(1);
    }
    printf("Dang tinh toan HMAC...\n");
    char hmac[65];
    compute_hmac(challenge, sizeof(challenge), hmac_key, hmac);
    if (SSL_write(ssl, hmac, 64) != 64) {
        log_event("Loi gui HMAC");
        SSL_shutdown(ssl);
        close(sock);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        free(hmac_key);
        free(transfer_filename);
        exit(1);
    }
    printf("Dang cho xac thuc tu server...\n");
    char response[10];
    if (SSL_read(ssl, response, sizeof(response)) <= 0 || strcmp(response, "OK") != 0) {
        log_event("Xac thuc HMAC that bai");
        SSL_shutdown(ssl);
        close(sock);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        free(hmac_key);
        free(transfer_filename);
        exit(1);
    }
    printf("Xac thuc thanh cong\n");
    printf("Dang gui thong tin tep: %s\n", transfer_filename);
    if (SSL_write(ssl, transfer_filename, strlen(transfer_filename) + 1) != (int)(strlen(transfer_filename) + 1)) {
        log_event("Loi gui ten tep");
        SSL_shutdown(ssl);
        close(sock);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        free(hmac_key);
        free(transfer_filename);
        exit(1);
    }
    long long offset = 0;
    if (SSL_write(ssl, &offset, sizeof(offset)) != sizeof(offset)) {
        log_event("Loi gui offset");
        SSL_shutdown(ssl);
        close(sock);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        free(hmac_key);
        free(transfer_filename);
        exit(1);
    }
    if (send_file(ssl, transfer_filename, &offset) != 0) {
        log_event("Gui tep that bai");
        SSL_shutdown(ssl);
        close(sock);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        free(hmac_key);
        free(transfer_filename);
        exit(1);
    }
    if (strcmp(transfer_filename, filename) != 0) {
        printf("Dang xoa tep zip tam thoi...\n");
        remove(transfer_filename);
        log_event("Da xoa tep zip tam thoi");
        printf("Da xoa tep zip tam thoi\n");
    }
    SSL_shutdown(ssl);
    close(sock);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
#ifdef _WIN32
    WSACleanup();
#endif
    log_event("Client ket thuc.");
    free(hmac_key);
    free(transfer_filename);
    return 0;
}