#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
本地靶标服务脚本 - 用于测试端口扫描器
在多个端口上模拟不同服务的典型Banner回显
"""

import socket
import threading
import time
import json
from typing import Dict, List, Any, Optional


class MockService:
    """模拟服务基类"""
    
    def __init__(self, port: int, service_name: str, version: str, banner: str):
        """
        初始化模拟服务
        
        Args:
            port: 监听端口
            service_name: 服务名称
            version: 服务版本
            banner: 服务Banner
        """
        self.port = port
        self.service_name = service_name
        self.version = version
        self.banner = banner
        self.running = False
        self.thread = None
        
    def start(self):
        """启动服务"""
        self.running = True
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        print(f"[+] 已启动 {self.service_name} 服务，端口: {self.port}")
        
    def stop(self):
        """停止服务"""
        self.running = False
        print(f"[-] 已停止 {self.service_name} 服务，端口: {self.port}")
        
    def _run(self):
        """运行服务的主循环"""
        try:
            server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server_socket.settimeout(1.0)
            server_socket.bind(('0.0.0.0', self.port))
            server_socket.listen(5)
            
            while self.running:
                try:
                    client_socket, client_address = server_socket.accept()
                    client_thread = threading.Thread(
                        target=self._handle_client,
                        args=(client_socket, client_address),
                        daemon=True
                    )
                    client_thread.start()
                except socket.timeout:
                    continue
                except Exception as e:
                    if self.running:
                        print(f"服务 {self.service_name} 接受连接时出错: {e}")
                        
            server_socket.close()
            
        except Exception as e:
            print(f"启动服务 {self.service_name} 时出错: {e}")
            
    def _handle_client(self, client_socket: socket.socket, client_address: tuple):
        """
        处理客户端连接
        
        Args:
            client_socket: 客户端socket
            client_address: 客户端地址
        """
        try:
            client_socket.settimeout(5.0)
            
            # 发送Banner（如果有）
            if self.banner:
                time.sleep(0.1)
                client_socket.sendall(self.banner.encode('utf-8'))
                
            # 接收并响应客户端数据
            while self.running:
                try:
                    data = client_socket.recv(1024)
                    if not data:
                        break
                        
                    # 处理不同服务的响应
                    response = self._get_response(data.decode('utf-8', errors='replace'))
                    if response:
                        client_socket.sendall(response.encode('utf-8'))
                        
                except socket.timeout:
                    break
                except Exception:
                    break
                    
        except Exception:
            pass
        finally:
            client_socket.close()
            
    def _get_response(self, request: str) -> str:
        """
        根据请求获取响应
        子类可以重写此方法以提供更真实的服务行为
        
        Args:
            request: 客户端请求
            
        Returns:
            服务响应
        """
        return ""


class MockHTTPService(MockService):
    """模拟HTTP服务"""
    
    def __init__(self, port: int, server_header: str = "Apache/2.4.41 (Ubuntu)"):
        banner = ""  # HTTP服务通常不主动发送Banner
        super().__init__(port, "HTTP", "2.4.41", banner)
        self.server_header = server_header
        
    def _get_response(self, request: str) -> str:
        if request.startswith("GET") or request.startswith("HEAD"):
            response = (
                "HTTP/1.1 200 OK\r\n"
                f"Server: {self.server_header}\r\n"
                "Content-Type: text/html\r\n"
                "Content-Length: 50\r\n"
                "\r\n"
                "<html><body>Test Page</body></html>"
            )
            return response
        return ""


class MockSSHService(MockService):
    """模拟SSH服务"""
    
    def __init__(self, port: int):
        banner = "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n"
        super().__init__(port, "SSH", "8.2p1", banner)
        
    def _get_response(self, request: str) -> str:
        # SSH协议握手，简单响应
        return ""


class MockFTPService(MockService):
    """模拟FTP服务"""
    
    def __init__(self, port: int):
        banner = "220 (vsFTPd 3.0.3)\r\n"
        super().__init__(port, "FTP", "3.0.3", banner)
        
    def _get_response(self, request: str) -> str:
        request_upper = request.upper()
        if "SYST" in request_upper:
            return "215 UNIX Type: L8\r\n"
        elif "HELP" in request_upper:
            return "214-The following commands are recognized.\r\n214 Help OK.\r\n"
        elif "USER" in request_upper:
            return "331 Please specify the password.\r\n"
        return ""


class MockSMTPService(MockService):
    """模拟SMTP服务"""
    
    def __init__(self, port: int):
        banner = "220 mail.example.com ESMTP Postfix (Ubuntu)\r\n"
        super().__init__(port, "SMTP", "3.5.6", banner)
        
    def _get_response(self, request: str) -> str:
        request_upper = request.upper()
        if "EHLO" in request_upper or "HELO" in request_upper:
            return "250-mail.example.com\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n250-VRFY\r\n250-ETRN\r\n250-STARTTLS\r\n250-AUTH PLAIN LOGIN\r\n250-AUTH=PLAIN LOGIN\r\n250-ENHANCEDSTATUSCODES\r\n250-8BITMIME\r\n250 DSN\r\n"
        return ""


class MockPOP3Service(MockService):
    """模拟POP3服务"""
    
    def __init__(self, port: int):
        banner = "+OK Dovecot ready.\r\n"
        super().__init__(port, "POP3", "2.3.10", banner)
        
    def _get_response(self, request: str) -> str:
        request_upper = request.upper()
        if "CAPA" in request_upper:
            return "+OK\r\nTOP\r\nUIDL\r\nRESP-CODES\r\nPIPELINING\r\nAUTH-RESP-CODE\r\nEXPIRE NEVER\r\nUSER\r\nSASL PLAIN\r\n.\r\n"
        elif "USER" in request_upper:
            return "+OK\r\n"
        return ""


class MockIMAPService(MockService):
    """模拟IMAP服务"""
    
    def __init__(self, port: int):
        banner = "* OK [CAPABILITY IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE LITERAL+ AUTH=PLAIN AUTH=LOGIN] Dovecot (Ubuntu) ready.\r\n"
        super().__init__(port, "IMAP", "2.3.10", banner)
        
    def _get_response(self, request: str) -> str:
        if "CAPABILITY" in request.upper():
            return "* CAPABILITY IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE SORT SORT=DISPLAY THREAD=REFERENCES THREAD=REFS THREAD=ORDEREDSUBJECT MULTIAPPEND URL-PARTIAL CATENATE UNSELECT CHILDREN NAMESPACE UIDPLUS LIST-EXTENDED I18NLEVEL=1 CONDSTORE QRESYNC ESEARCH ESORT SEARCHRES WITHIN CONTEXT=SEARCH LIST-STATUS BINARY MOVE SNIPPET=FUZZY PREVIEW=FUZZY STATUS=SIZE SAVEDATE LITERAL+ NOTIFY SPECIAL-USE\r\nA001 OK CAPABILITY completed.\r\n"
        elif "NOOP" in request.upper():
            return "A001 OK NOOP completed.\r\n"
        return ""


class MockRedisService(MockService):
    """模拟Redis服务"""
    
    def __init__(self, port: int):
        banner = ""  # Redis不主动发送Banner
        super().__init__(port, "Redis", "6.0.9", banner)
        
    def _get_response(self, request: str) -> str:
        request_upper = request.upper()
        if "PING" in request_upper:
            return "+PONG\r\n"
        elif "INFO" in request_upper:
            return "$100\r\n# Server\r\nredis_version:6.0.9\r\nredis_git_sha1:00000000\r\nredis_git_dirty:0\r\nredis_build_id:48486f2c4f881c2b\r\nredis_mode:standalone\r\nos:Linux 5.4.0-88-generic x86_64\r\narch_bits:64\r\nmultiplexing_api:epoll\r\natomicvar_api:atomic-builtin\r\ngcc_version:9.3.0\r\nprocess_id:1234\r\nrun_id:abc123def456\r\ntcp_port:6379\r\nuptime_in_seconds:1000\r\nuptime_in_days:0\r\nhz:10\r\nconfigured_hz:10\r\nlru_clock:1234567\r\nexecutable:/usr/bin/redis-server\r\nconfig_file:/etc/redis/redis.conf\r\nio_threads_active:0\r\n"
        return ""


class MockVNCService(MockService):
    """模拟VNC服务"""
    
    def __init__(self, port: int):
        banner = "RFB 003.008\n"
        super().__init__(port, "VNC", "3.8", banner)


class MockHTTProxyService(MockService):
    """模拟HTTP代理服务"""
    
    def __init__(self, port: int):
        banner = ""  # 代理服务通常不主动发送Banner
        super().__init__(port, "HTTP Proxy", "1.0", banner)
        
    def _get_response(self, request: str) -> str:
        if request.startswith("GET") or request.startswith("HEAD"):
            response = (
                "HTTP/1.1 200 Connection established\r\n"
                "Via: 1.1 proxy.example.com:8080 (squid/4.13)\r\n"
                "X-Cache: MISS from proxy.example.com\r\n"
                "X-Cache-Lookup: MISS from proxy.example.com:8080\r\n"
                "Connection: keep-alive\r\n"
                "\r\n"
                "<html><body>Proxy Test Page</body></html>"
            )
            return response
        return ""


class TargetServiceManager:
    """靶标服务管理器"""
    
    def __init__(self):
        """初始化服务管理器"""
        self.services: List[MockService] = []
        self._setup_services()
        
    def _setup_services(self):
        """设置所有模拟服务"""
        # 添加各种模拟服务，使用非特权端口以便普通用户运行
        self.services.append(MockHTTPService(8080, "Apache/2.4.41 (Ubuntu)"))
        self.services.append(MockSSHService(2222))
        self.services.append(MockFTPService(2121))
        self.services.append(MockSMTPService(2525))
        self.services.append(MockPOP3Service(1110))
        self.services.append(MockIMAPService(1430))
        self.services.append(MockRedisService(63790))
        self.services.append(MockVNCService(5901))
        self.services.append(MockHTTProxyService(8888))
        
    def start_all(self):
        """启动所有服务"""
        print("=" * 60)
        print("启动靶标服务...")
        print("=" * 60)
        
        for service in self.services:
            service.start()
            
        print("\n所有服务已启动，监听端口如下:")
        print("-" * 60)
        for service in self.services:
            print(f"  端口 {service.port}: {service.service_name} v{service.version}")
        print("-" * 60)
        
    def stop_all(self):
        """停止所有服务"""
        print("\n停止所有靶标服务...")
        for service in self.services:
            service.stop()
        print("所有服务已停止")
        
    def get_expected_results(self) -> List[Dict[str, Any]]:
        """
        获取预期的扫描结果
        
        Returns:
            预期结果列表
        """
        expected = []
        for service in self.services:
            expected.append({
                "port": service.port,
                "service": service.service_name,
                "version": service.version,
                "banner": service.banner
            })
        return expected
        
    def save_expected_results(self, filepath: str):
        """
        保存预期结果到文件
        
        Args:
            filepath: 文件路径
        """
        expected = self.get_expected_results()
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(expected, f, ensure_ascii=False, indent=2)
        print(f"预期结果已保存到: {filepath}")


def main():
    """主函数"""
    import argparse
    
    parser = argparse.ArgumentParser(
        description="本地靶标服务 - 用于测试端口扫描器",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument(
        "--action",
        choices=["start", "stop", "test"],
        default="start",
        help="操作类型: start(启动服务), stop(停止服务), test(测试模式)"
    )
    
    parser.add_argument(
        "--save-expected",
        type=str,
        default="",
        help="保存预期结果到指定文件"
    )
    
    args = parser.parse_args()
    
    manager = TargetServiceManager()
    
    if args.save_expected:
        manager.save_expected_results(args.save_expected)
        
    if args.action == "start":
        manager.start_all()
        
        print("\n靶标服务正在运行...")
        print("按 Ctrl+C 停止服务")
        print("测试命令示例:")
        print(f"  python3 port_scanner.py --targets 127.0.0.1 --ports {','.join(str(s.port) for s in manager.services)}")
        print()
        
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\n")
            manager.stop_all()
            
    elif args.action == "test":
        # 测试模式：启动服务，等待扫描，然后停止
        manager.start_all()
        
        print("\n测试模式: 服务将运行30秒后自动停止")
        print("请在此期间运行端口扫描器进行测试")
        print()
        
        try:
            for i in range(30, 0, -1):
                print(f"\r剩余时间: {i} 秒", end="")
                time.sleep(1)
            print("\n")
        except KeyboardInterrupt:
            print("\n")
            
        manager.stop_all()


if __name__ == "__main__":
    main()
