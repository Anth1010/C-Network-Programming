#!/bin/bash

# Hàm kiểm tra và chạy lệnh với quyền sudo nếu cần
run_with_sudo() {
    if [ "$EUID" -ne 0 ]; then
        echo "Yêu cầu quyền sudo để thực thi lệnh: $@"
        sudo "$@"
    else
        "$@"
    fi
}

# Kiểm tra hệ điều hành
echo "Kiểm tra hệ điều hành..."
if [[ "$OSTYPE" == "linux-gnu"* ]]; then
    echo "Đang chạy trên Linux"
    echo "Cài đặt GCC, OpenSSL và các thư viện cần thiết..."
    run_with_sudo apt-get update
    run_with_sudo apt-get install -y gcc libssl-dev libc6-dev
    echo "Mở cổng 8080..."
    run_with_sudo ufw allow 8080
elif [[ "$OSTYPE" == "darwin"* ]]; then
    echo "Đang chạy trên macOS"
    if ! command -v brew &> /dev/null; then
        echo "Homebrew chưa được cài đặt. Bạn có muốn cài Homebrew không? (y/n)"
        read -r response
        if [[ "$response" == "y" ]]; then
            /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
        else
            echo "Homebrew là cần thiết để cài OpenSSL. Thoát."
            exit 1
        fi
    fi
    echo "Cài đặt OpenSSL..."
    brew install openssl
    echo "macOS: Vui lòng cấu hình cổng 8080 thủ công nếu cần (pfctl)."
elif [[ "$OSTYPE" == "msys" || "$OSTYPE" == "win32" || "$OSTYPE" == "cygwin" ]]; then
    echo "Đang chạy trên Windows (MSYS2/Cygwin)"
    echo "Cài đặt GCC và OpenSSL..."
    pacman -Syu --noconfirm
    pacman -S --noconfirm mingw-w64-x86_64-gcc mingw-w64-x86_64-openssl
    echo "Mở cổng 8080..."
    netsh advfirewall firewall add rule name="Open Port 8080" dir=in action=allow protocol=TCP localport=8080
else
    echo "Hệ điều hành không được hỗ trợ: $OSTYPE"
    exit 1
fi

# Kiểm tra sự tồn tại và nội dung của file nguồn
echo "Kiểm tra file nguồn..."
if [ ! -f "server.c" ]; then
    echo "Lỗi: Không tìm thấy server.c trong thư mục hiện tại"
    exit 1
fi
if [ ! -s "server.c" ]; then
    echo "Lỗi: server.c tồn tại nhưng trống hoặc không có nội dung"
    exit 1
fi
if [ ! -f "client.c" ]; then
    echo "Lỗi: Không tìm thấy client.c trong thư mục hiện tại"
    exit 1
fi
if [ ! -s "client.c" ]; then
    echo "Lỗi: client.c tồn tại nhưng trống hoặc không có nội dung"
    exit 1
fi

# Biên dịch mã
echo "Biên dịch server và client..."
if [[ "$OSTYPE" == "darwin"* ]]; then
    gcc server.c -o server -I/usr/local/opt/openssl/include -L/usr/local/opt/openssl/lib -lssl -lcrypto -v -Wall > server_compile.log 2>&1
    if [ $? -ne 0 ]; then
        echo "Lỗi biên dịch server.c. Chi tiết lỗi:"
        cat server_compile.log
        echo "Kiểm tra xem file server.c có bao gồm '#include <netinet/tcp.h>' cho TCP_NODELAY chưa."
        exit 1
    fi
    gcc client.c -o client -I/usr/local/opt/openssl/include -L/usr/local/opt/openssl/lib -lssl -lcrypto -v -Wall > client_compile.log 2>&1
    if [ $? -ne 0 ]; then
        echo "Lỗi biên dịch client.c. Chi tiết lỗi:"
        cat client_compile.log
        exit 1
    fi
elif [[ "$OSTYPE" == "msys" || "$OSTYPE" == "win32" || "$OSTYPE" == "cygwin" ]]; then
    /mingw64/bin/gcc server.c -o server -I/mingw64/include -L/mingw64/lib -lws2_32 -lssl -lcrypto -v -Wall > server_compile.log 2>&1
    if [ $? -ne 0 ]; then
        echo "Lỗi biên dịch server.c. Chi tiết lỗi:"
        cat server_compile.log
        echo "Kiểm tra xem file server.c có bao gồm '#include <winsock2.h>' cho Windows networking chưa."
        exit 1
    fi
    /mingw64/bin/gcc client.c -o client -I/mingw64/include -L/mingw64/lib -lws2_32 -lssl -lcrypto -v -Wall > client_compile.log 2>&1
    if [ $? -ne 0 ]; then
        echo "Lỗi biên dịch client.c. Chi tiết lỗi:"
        cat client_compile.log
        exit 1
    fi
else
    gcc server.c -o server -lssl -lcrypto -v -Wall > server_compile.log 2>&1
    if [ $? -ne 0 ]; then
        echo "Lỗi biên dịch server.c. Chi tiết lỗi:"
        cat server_compile.log
        echo "Kiểm tra xem file server.c có bao gồm '#include <netinet/tcp.h>' cho TCP_NODELAY chưa."
        exit 1
    fi
    gcc client.c -o client -lssl -lcrypto -v -Wall > client_compile.log 2>&1
    if [ $? -ne 0 ]; then
        echo "Lỗi biên dịch client.c. Chi tiết lỗi:"
        cat client_compile.log
        exit 1
    fi
fi

echo "Cài đặt hoàn tất! Chạy './server' và './client <IP> <filename> <port>' để bắt đầu."
