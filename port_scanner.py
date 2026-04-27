#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
端口扫描器 - 用于资产盘点和渗透测试前的端口识别
"""

import argparse
import json
import socket
import struct
import threading
import time
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Any, Optional, Tuple
import ipaddress


class PortScanner:
    """端口扫描器核心类"""
    
    def __init__(self, targets: str, ports: str, scan_type: str = "connect", 
                 rate: int = 100, timeout: float = 2.0, 
                 fingerprint_path: str = "./fingerprint_database.json"):
        """
        初始化端口扫描器
        
        Args:
            targets: 目标IP或网段，如 "192.168.1.1" 或 "192.168.1.0/24"
            ports: 端口范围，如 "1-1000" 或 "80,443,8080"
            scan_type: 扫描类型，"syn" 或 "connect"
            rate: 发包速率（包/秒）
            timeout: 连接超时时间（秒）
            fingerprint_path: 指纹库文件路径
        """
        self.targets = self._parse_targets(targets)
        self.ports = self._parse_ports(ports)
        self.scan_type = scan_type
        self.rate = rate
        self.timeout = timeout
        self.fingerprint_path = fingerprint_path
        self.fingerprints = self._load_fingerprints()
        self.rate_limit = threading.Lock()
        self.last_send_time = 0
        
    def _parse_targets(self, targets_str: str) -> List[str]:
        """
        解析目标IP或网段
        
        Args:
            targets_str: 目标字符串，支持单个IP或CIDR格式
            
        Returns:
            解析后的IP地址列表
        """
        targets = []
        for target_part in targets_str.replace(',', ' ').split():
            try:
                # 尝试解析为网络段
                network = ipaddress.ip_network(target_part, strict=False)
                for ip in network.hosts():
                    targets.append(str(ip))
            except ValueError:
                # 尝试解析为单个IP
                try:
                    ip = ipaddress.ip_address(target_part)
                    targets.append(str(ip))
                except ValueError:
                    # 尝试解析为域名
                    try:
                        ip = socket.gethostbyname(target_part)
                        targets.append(ip)
                    except socket.gaierror:
                        print(f"警告: 无法解析目标地址 '{target_part}'")
        return list(set(targets))  # 去重
    
    def _parse_ports(self, ports_str: str) -> List[int]:
        """
        解析端口范围
        
        Args:
            ports_str: 端口字符串，如 "1-1000" 或 "80,443,8080"
            
        Returns:
            解析后的端口列表
        """
        ports = []
        for port_part in ports_str.split(','):
            if '-' in port_part:
                # 范围格式
                start, end = map(int, port_part.split('-'))
                if 1 <= start <= 65535 and 1 <= end <= 65535 and start <= end:
                    ports.extend(range(start, end + 1))
            else:
                # 单个端口
                port = int(port_part)
                if 1 <= port <= 65535:
                    ports.append(port)
        return sorted(list(set(ports)))  # 去重并排序
    
    def _load_fingerprints(self) -> List[Dict[str, Any]]:
        """
        加载指纹库
        
        Returns:
            指纹库列表
        """
        try:
            with open(self.fingerprint_path, 'r', encoding='utf-8') as f:
                return json.load(f)
        except FileNotFoundError:
            print(f"警告: 指纹库文件 '{self.fingerprint_path}' 未找到")
            return []
        except json.JSONDecodeError as e:
            print(f"警告: 指纹库文件格式错误: {e}")
            return []
    
    def _rate_limiter(self):
        """
        速率限制器
        确保发送速率不超过设定值
        """
        with self.rate_limit:
            current_time = time.time()
            expected_interval = 1.0 / self.rate
            time_since_last = current_time - self.last_send_time
            
            if time_since_last < expected_interval:
                time.sleep(expected_interval - time_since_last)
            
            self.last_send_time = time.time()
    
    def scan_port_connect(self, target: str, port: int) -> Dict[str, Any]:
        """
        使用全连接扫描方式扫描单个端口
        
        Args:
            target: 目标IP地址
            port: 端口号
            
        Returns:
            包含扫描结果的字典
        """
        self._rate_limiter()
        
        result = {
            "target": target,
            "port": port,
            "status": "closed",
            "service": None,
            "version": None,
            "banner": None
        }
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            
            # 尝试连接
            connection_result = sock.connect_ex((target, port))
            
            if connection_result == 0:
                result["status"] = "open"
                
                # 尝试获取Banner
                banner = self._grab_banner(sock, port)
                result["banner"] = banner
                
                # 尝试识别服务
                service_info = self._identify_service(port, banner)
                if service_info:
                    result["service"] = service_info.get("service")
                    result["version"] = service_info.get("version")
            
            sock.close()
            
        except socket.error as e:
            # 端口关闭或无法连接
            pass
        except Exception as e:
            print(f"扫描 {target}:{port} 时发生错误: {e}")
        
        return result
    
    def scan_port_syn(self, target: str, port: int) -> Dict[str, Any]:
        """
        使用SYN半开放扫描方式扫描单个端口
        注意：此方法需要root权限
        
        Args:
            target: 目标IP地址
            port: 端口号
            
        Returns:
            包含扫描结果的字典
        """
        # 简化的SYN扫描实现（实际生产环境建议使用scapy等库）
        # 由于SYN扫描需要原始套接字权限，这里提供一个简化版本
        # 在实际环境中，建议使用scapy或nmap的python绑定
        
        self._rate_limiter()
        
        result = {
            "target": target,
            "port": port,
            "status": "closed",
            "service": None,
            "version": None,
            "banner": None
        }
        
        try:
            # 尝试创建原始套接字（需要root权限）
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
                sock.settimeout(self.timeout)
                
                # 构建IP和TCP头部（简化版）
                source_ip = self._get_source_ip()
                source_port = 54321  # 临时源端口
                
                # 构建IP头部
                ip_header = self._build_ip_header(source_ip, target)
                
                # 构建TCP SYN包
                tcp_header = self._build_tcp_header(source_port, port, source_ip, target)
                
                # 发送SYN包
                sock.sendto(ip_header + tcp_header, (target, 0))
                
                # 接收响应
                try:
                    data, _ = sock.recvfrom(4096)
                    
                    # 解析IP头部（前20字节）
                    ip_header_len = (data[0] & 0x0F) * 4
                    tcp_header = data[ip_header_len:ip_header_len + 20]
                    
                    # 解析TCP标志位
                    flags = tcp_header[13]
                    
                    # SYN-ACK标志位 (0x12) 表示端口开放
                    if flags & 0x12:
                        result["status"] = "open"
                        
                        # 尝试通过完整连接获取Banner
                        try:
                            conn_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                            conn_sock.settimeout(self.timeout)
                            if conn_sock.connect_ex((target, port)) == 0:
                                banner = self._grab_banner(conn_sock, port)
                                result["banner"] = banner
                                service_info = self._identify_service(port, banner)
                                if service_info:
                                    result["service"] = service_info.get("service")
                                    result["version"] = service_info.get("version")
                            conn_sock.close()
                        except:
                            pass
                    # RST标志位 (0x04) 表示端口关闭
                    
                except socket.timeout:
                    # 超时，可能是过滤了
                    result["status"] = "filtered"
                
                sock.close()
                
            except PermissionError:
                # 没有root权限，降级到connect扫描
                print("警告: SYN扫描需要root权限，将使用connect扫描代替")
                return self.scan_port_connect(target, port)
                
        except Exception as e:
            print(f"SYN扫描 {target}:{port} 时发生错误: {e}")
            # 发生错误时尝试connect扫描
            return self.scan_port_connect(target, port)
        
        return result
    
    def _get_source_ip(self) -> str:
        """获取本机IP地址"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except:
            return "127.0.0.1"
    
    def _build_ip_header(self, source_ip: str, dest_ip: str) -> bytes:
        """
        构建IP头部
        """
        # IP头部字段
        version_ihl = (4 << 4) | 5  # 版本4，头部长度5（20字节）
        tos = 0
        total_length = 20 + 20  # IP头部 + TCP头部
        identification = 54321
        frag_off = 0
        ttl = 64
        protocol = socket.IPPROTO_TCP
        check = 0
        source_addr = socket.inet_aton(source_ip)
        dest_addr = socket.inet_aton(dest_ip)
        
        # 构建头部
        ip_header = struct.pack('!BBHHHBBH4s4s',
                                version_ihl, tos, total_length,
                                identification, frag_off, ttl, protocol,
                                check, source_addr, dest_addr)
        
        return ip_header
    
    def _build_tcp_header(self, source_port: int, dest_port: int, 
                          source_ip: str, dest_ip: str) -> bytes:
        """
        构建TCP头部（SYN标志位）
        """
        seq = 0
        ack_seq = 0
        doff_reserved = 5 << 4  # 数据偏移5（20字节）
        tcp_flags = 2  # SYN标志位
        window = socket.htons(5840)
        check = 0
        urg_ptr = 0
        
        # 临时头部用于计算校验和
        tcp_header = struct.pack('!HHLLBBHHH',
                                source_port, dest_port,
                                seq, ack_seq,
                                doff_reserved, tcp_flags,
                                window, check, urg_ptr)
        
        # 构建伪头部
        source_addr = socket.inet_aton(source_ip)
        dest_addr = socket.inet_aton(dest_ip)
        placeholder = 0
        protocol = socket.IPPROTO_TCP
        tcp_length = len(tcp_header)
        
        psh = struct.pack('!4s4sBBH',
                          source_addr, dest_addr,
                          placeholder, protocol, tcp_length)
        
        # 计算校验和
        checksum = self._calculate_checksum(psh + tcp_header)
        
        # 重新构建TCP头部，包含正确的校验和
        tcp_header = struct.pack('!HHLLBBHHH',
                                source_port, dest_port,
                                seq, ack_seq,
                                doff_reserved, tcp_flags,
                                window, checksum, urg_ptr)
        
        return tcp_header
    
    def _calculate_checksum(self, data: bytes) -> int:
        """
        计算网络校验和
        """
        if len(data) % 2 != 0:
            data += b'\x00'
        
        s = sum(struct.unpack('!%dH' % (len(data) // 2), data))
        s = (s >> 16) + (s & 0xFFFF)
        s += s >> 16
        return ~s & 0xFFFF
    
    def _grab_banner(self, sock: socket.socket, port: int) -> Optional[str]:
        """
        抓取服务Banner
        
        Args:
            sock: 已连接的socket对象
            port: 端口号（用于决定发送什么探针）
            
        Returns:
            服务Banner字符串，或None
        """
        try:
            sock.settimeout(self.timeout)
            
            # 对于常见端口，发送特定探针
            probes = self._get_probes_for_port(port)
            
            banner = b""
            
            # 尝试接收初始Banner
            try:
                initial_data = sock.recv(4096)
                if initial_data:
                    banner += initial_data
            except socket.timeout:
                pass
            
            # 发送探针并接收响应
            for probe in probes:
                try:
                    sock.send(probe)
                    time.sleep(0.1)  # 等待响应
                    response = sock.recv(4096)
                    if response:
                        banner += response
                except:
                    pass
            
            # 解码Banner
            if banner:
                # 尝试不同的编码
                for encoding in ['utf-8', 'latin-1', 'ascii']:
                    try:
                        return banner.decode(encoding, errors='replace').strip()
                    except:
                        continue
                
                # 如果都失败，返回十六进制表示
                return banner.hex()
            
            return None
            
        except Exception as e:
            return None
    
    def _get_probes_for_port(self, port: int) -> List[bytes]:
        """
        根据端口获取探针列表
        
        Args:
            port: 端口号
            
        Returns:
            探针字节列表
        """
        probes = []
        
        # HTTP/HTTPS探针 - 包括常见的HTTP端口和代理端口
        http_ports = [80, 443, 8080, 8443, 8000, 3000, 5000, 8888, 9090, 9999]
        if port in http_ports:
            probes.append(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
            probes.append(b"HEAD / HTTP/1.0\r\n\r\n")
        
        # FTP探针
        ftp_ports = [21, 2121, 2100, 3535]
        if port in ftp_ports:
            probes.append(b"HELP\r\n")
            probes.append(b"SYST\r\n")
        
        # SMTP探针
        smtp_ports = [25, 465, 587, 2525, 2500]
        if port in smtp_ports:
            probes.append(b"EHLO localhost\r\n")
            probes.append(b"HELO localhost\r\n")
        
        # POP3探针
        pop3_ports = [110, 995, 1110]
        if port in pop3_ports:
            probes.append(b"CAPA\r\n")
            probes.append(b"USER test\r\n")
        
        # IMAP探针
        imap_ports = [143, 993, 1430]
        if port in imap_ports:
            probes.append(b"A001 CAPABILITY\r\n")
            probes.append(b"A001 NOOP\r\n")
        
        # SSH探针（通常不需要发送探针，服务器会主动发送Banner）
        ssh_ports = [22, 2222, 2200]
        if port in ssh_ports:
            pass
        
        # Redis探针 - 包括默认端口和常见的替代端口
        redis_ports = [6379, 63790, 6380, 16379]
        if port in redis_ports:
            probes.append(b"PING\r\n")
            probes.append(b"INFO\r\n")
        
        # MySQL探针
        mysql_ports = [3306, 33060, 3307]
        if port in mysql_ports:
            # MySQL会在连接后发送初始包，不需要额外探针
            pass
        
        # VNC探针
        vnc_ports = [5900, 5901, 5902, 5903]
        if port in vnc_ports:
            pass  # VNC会主动发送Banner
        
        # 通用探针 - 放在最后，避免干扰特定服务的识别
        probes.append(b"\r\n")
        probes.append(b"\n")
        probes.append(b"HELP\r\n")
        probes.append(b"GET /\r\n")
        
        return probes
    
    def _identify_service(self, port: int, banner: Optional[str]) -> Optional[Dict[str, str]]:
        """
        根据端口和Banner识别服务
        
        Args:
            port: 端口号
            banner: 服务Banner
            
        Returns:
            包含服务名称和版本的字典，或None
        """
        if not banner:
            # 没有Banner，尝试根据默认端口识别
            for fp in self.fingerprints:
                if fp.get("default_port") == port:
                    return {
                        "service": fp.get("service"),
                        "version": "未知"
                    }
            return None
        
        # 有Banner，尝试匹配指纹
        # 首先按优先级排序指纹（如果有priority字段）
        sorted_fingerprints = sorted(
            self.fingerprints,
            key=lambda x: x.get("priority", 0),
            reverse=True
        )
        
        best_match = None
        best_match_score = 0
        
        for fp in sorted_fingerprints:
            service = fp.get("service")
            patterns = fp.get("patterns", [])
            
            # 检查该服务是否有多个模式需要匹配
            # 例如 HTTP Proxy 需要同时匹配 HTTP 响应和 Via 头
            required_patterns = [p for p in patterns if p.get("required", False)]
            
            # 如果有必需的模式，先检查是否都匹配
            if required_patterns:
                all_required_match = True
                for req_pattern in required_patterns:
                    regex = req_pattern.get("regex")
                    try:
                        if not re.search(regex, banner):
                            all_required_match = False
                            break
                    except:
                        all_required_match = False
                        break
                
                if not all_required_match:
                    continue  # 必需的模式不匹配，跳过该服务
            
            for pattern in patterns:
                regex = pattern.get("regex")
                pattern_type = pattern.get("type", "banner")
                
                # 跳过UDP特定的模式，因为我们处理的是TCP连接
                if pattern_type == "udp":
                    continue
                
                try:
                    match = re.search(regex, banner)
                    if match:
                        # 计算匹配分数
                        score = 0
                        
                        # 如果是完整匹配（从开头开始），加分
                        if match.start() == 0:
                            score += 10
                        
                        # 如果匹配长度较长，加分
                        score += len(match.group(0))
                        
                        # 如果服务的默认端口与当前端口匹配，加分
                        # 但对于一些服务（如HTTP Proxy），需要更严格的匹配
                        port_match_bonus = 50
                        
                        # 特殊处理：HTTP Proxy 的识别逻辑
                        if service == "HTTP Proxy":
                            # 检查是否有 Via 头（这是代理服务器的特征）
                            via_match = re.search(r"Via:", banner, re.IGNORECASE)
                            if via_match:
                                # 有 Via 头，给予额外加分，确保优先识别为代理
                                score += 100
                            else:
                                # 没有 Via 头，不给予端口匹配加分，避免误判
                                port_match_bonus = 0
                        
                        if fp.get("default_port") == port:
                            score += port_match_bonus
                        
                        # 如果有优先级，加分
                        score += fp.get("priority", 0) * 5
                        
                        # 尝试提取版本
                        version = "未知"
                        if "version_group" in pattern:
                            try:
                                version = match.group(pattern["version_group"])
                                score += 20  # 能提取版本的匹配更可靠
                            except:
                                pass
                        elif "default_version" in pattern:
                            version = pattern["default_version"]
                        
                        # 尝试提取软件名称
                        software = ""
                        if "software_group" in pattern:
                            try:
                                software = match.group(pattern["software_group"])
                                score += 10
                            except:
                                pass
                        
                        # 更新最佳匹配
                        if score > best_match_score:
                            best_match_score = score
                            best_match = {
                                "service": service,
                                "version": version,
                                "software": software,
                                "score": score
                            }
                        
                except re.error as e:
                    # 正则表达式错误，跳过
                    continue
        
        # 如果有最佳匹配，返回它
        if best_match:
            return {
                "service": best_match["service"],
                "version": best_match["version"],
                "software": best_match["software"]
            }
        
        # 没有匹配到指纹，尝试基于默认端口
        for fp in self.fingerprints:
            if fp.get("default_port") == port:
                return {
                    "service": fp.get("service"),
                    "version": "未知"
                }
        
        return None
    
    def scan(self) -> List[Dict[str, Any]]:
        """
        执行完整的端口扫描
        
        Returns:
            扫描结果列表
        """
        results = []
        
        # 准备所有扫描任务
        scan_tasks = []
        for target in self.targets:
            for port in self.ports:
                scan_tasks.append((target, port))
        
        # 确定使用的扫描函数
        scan_func = self.scan_port_connect
        if self.scan_type == "syn":
            scan_func = self.scan_port_syn
        
        # 使用线程池执行扫描
        print(f"开始扫描，目标数量: {len(self.targets)}，端口数量: {len(self.ports)}")
        print(f"扫描类型: {self.scan_type}，发包速率: {self.rate} 包/秒")
        print("-" * 60)
        
        # 动态调整线程数，确保不超过速率限制
        max_workers = min(self.rate, 100)  # 最大100个线程
        
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            # 提交所有任务
            future_to_task = {
                executor.submit(scan_func, target, port): (target, port)
                for target, port in scan_tasks
            }
            
            # 收集结果
            completed = 0
            total = len(scan_tasks)
            
            for future in as_completed(future_to_task):
                try:
                    result = future.result()
                    results.append(result)
                    
                    # 显示开放端口
                    if result["status"] == "open":
                        service_info = result["service"] or "未知"
                        version_info = result["version"] or ""
                        print(f"[+] {result['target']}:{result['port']} - {service_info} {version_info}")
                    
                    completed += 1
                    if completed % 100 == 0:
                        print(f"进度: {completed}/{total} ({completed*100//total}%)")
                        
                except Exception as e:
                    task = future_to_task[future]
                    print(f"扫描任务 {task[0]}:{task[1]} 执行失败: {e}")
        
        print("-" * 60)
        print(f"扫描完成，共发现 {sum(1 for r in results if r['status'] == 'open')} 个开放端口")
        
        return results
    
    def save_results(self, results: List[Dict[str, Any]], output_path: str):
        """
        保存扫描结果到文件
        
        Args:
            results: 扫描结果列表
            output_path: 输出文件路径
        """
        try:
            with open(output_path, 'w', encoding='utf-8') as f:
                json.dump(results, f, ensure_ascii=False, indent=2)
            print(f"结果已保存到: {output_path}")
        except Exception as e:
            print(f"保存结果时发生错误: {e}")


def load_scan_profile() -> Dict[str, Any]:
    """
    加载扫描参数配置文件
    
    Returns:
        参数配置字典，按keyword索引
    """
    try:
        with open("./scan-profile.json", 'r', encoding='utf-8') as f:
            profile_list = json.load(f)
        
        # 转换为字典，方便索引
        profile_dict = {}
        for item in profile_list:
            keyword = item.get("keyword", "").lstrip('-')
            profile_dict[keyword] = item
        
        return profile_dict
    except FileNotFoundError:
        print("警告: scan-profile.json 文件未找到，将使用默认参数")
        return {}
    except json.JSONDecodeError as e:
        print(f"警告: scan-profile.json 文件格式错误: {e}")
        return {}


def main():
    """主函数"""
    # 加载参数配置
    profile = load_scan_profile()
    
    # 创建参数解析器
    parser = argparse.ArgumentParser(
        description="端口扫描器 - 用于资产盘点和渗透测试前的端口识别",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    # 添加参数
    parser.add_argument(
        "--targets",
        required=profile.get("targets", {}).get("must", True),
        default=profile.get("targets", {}).get("default", ""),
        help=profile.get("targets", {}).get("desc", "目标IP地址或网段")
    )
    
    parser.add_argument(
        "--ports",
        default=profile.get("ports", {}).get("default", "1-1000"),
        help=profile.get("ports", {}).get("desc", "端口范围")
    )
    
    parser.add_argument(
        "--scan-type",
        choices=["syn", "connect"],
        default=profile.get("scan-type", {}).get("default", "connect"),
        help=profile.get("scan-type", {}).get("desc", "扫描类型")
    )
    
    parser.add_argument(
        "--rate",
        type=int,
        default=int(profile.get("rate", {}).get("default", "100")),
        help=profile.get("rate", {}).get("desc", "发包速率")
    )
    
    parser.add_argument(
        "--fingerprint-path",
        default=profile.get("fingerprint-path", {}).get("default", "./fingerprint_database.json"),
        help=profile.get("fingerprint-path", {}).get("desc", "指纹库文件路径")
    )
    
    parser.add_argument(
        "--timeout",
        type=float,
        default=float(profile.get("timeout", {}).get("default", "2.0")),
        help=profile.get("timeout", {}).get("desc", "连接超时时间")
    )
    
    parser.add_argument(
        "--output",
        default=profile.get("output", {}).get("default", ""),
        help=profile.get("output", {}).get("desc", "输出结果文件路径")
    )
    
    # 解析参数
    args = parser.parse_args()
    
    # 验证必要参数
    if not args.targets:
        parser.error("--targets 参数是必需的")
    
    # 创建扫描器实例
    scanner = PortScanner(
        targets=args.targets,
        ports=args.ports,
        scan_type=args.scan_type,
        rate=args.rate,
        timeout=args.timeout,
        fingerprint_path=args.fingerprint_path
    )
    
    # 执行扫描
    results = scanner.scan()
    
    # 保存结果（如果指定了输出路径）
    if args.output:
        scanner.save_results(results, args.output)
    
    # 显示详细结果
    print("\n" + "=" * 60)
    print("扫描结果详情:")
    print("=" * 60)
    
    # 按目标分组显示
    results_by_target = {}
    for result in results:
        target = result["target"]
        if target not in results_by_target:
            results_by_target[target] = []
        results_by_target[target].append(result)
    
    for target, target_results in results_by_target.items():
        print(f"\n目标: {target}")
        print("-" * 60)
        
        # 只显示开放的端口
        open_ports = [r for r in target_results if r["status"] == "open"]
        if open_ports:
            for result in sorted(open_ports, key=lambda x: x["port"]):
                service = result["service"] or "未知"
                version = result["version"] or "未知"
                banner = result["banner"] or "无Banner"
                
                # 截断过长的Banner
                if len(banner) > 100:
                    banner = banner[:100] + "..."
                
                print(f"  端口: {result['port']}")
                print(f"    状态: {result['status']}")
                print(f"    服务: {service}")
                print(f"    版本: {version}")
                print(f"    Banner: {banner}")
                print()
        else:
            print("  没有发现开放端口")


if __name__ == "__main__":
    main()
