
"""Autonomous Network Guardian - Part 1: Watch (Week 14)."""


from concurrent.futures import ThreadPoolExecutor

import csv

from datetime import datetime

import os

import time


from netmiko import ConnectHandler

import yaml


PLAYBOOK = "deploy_golden.yaml"

INVENTORY_FILE = "inventory.yaml"

STATE_FILE = "desired_state.yaml"

MAX_WORKERS = 7



def load_desired_state(path=STATE_FILE):

    """Memuat kebijakan golden state dari file YAML."""

    with open(path, "r", encoding="utf-8") as file_obj:

        return yaml.safe_load(file_obj)



def load_inventory(path=INVENTORY_FILE):

    """Membaca daftar perangkat dan kredensial SSH dari inventory.yaml."""

    with open(path, "r", encoding="utf-8") as file_obj:

        inv = yaml.safe_load(file_obj)


    all_vars = inv.get("all", {}).get("vars", {})

    children = inv.get("all", {}).get("children", {})

    devices = []


    for group_name, group_data in children.items():

        role = "router" if "router" in group_name else "switch"

        group_vars = group_data.get("vars", {})

        hosts = group_data.get("hosts", {})


        for name, host_vars in hosts.items():

            merged = {**all_vars, **group_vars, **(host_vars or {})}

            netmiko_params = {

                "device_type": "cisco_ios",

                "host": merged["ansible_host"],

                "username": str(merged["ansible_user"]),

                "password": str(merged["ansible_password"]),

                "secret": str(

                    merged.get(

                        "ansible_become_password", merged["ansible_password"]

                    )

                ),

                "fast_cli": False,

            }

            devices.append(

                {"name": name, "role": role, "netmiko": netmiko_params}

            )


    return devices



def check_hostname(conn, name, xyz):

    """GS-01: Memeriksa hostname perangkat dari prompt CLI."""

    expected = f"{name}-{xyz}"

    prompt = conn.find_prompt().strip()

    actual_host = prompt.rstrip("#>")


    if actual_host == expected:

        return {

            "code": "GS-01",

            "item": "hostname",

            "expected": expected,

            "actual": actual_host,

            "status": "COMPLIANT",

        }

    return {

        "code": "GS-01",

        "item": "hostname",

        "expected": expected,

        "actual": f"renamed to {actual_host}",

        "status": "DRIFT",

    }



def check_syslog(conn, syslog_ip):

    """GS-02: Memeriksa keberadaan konfigurasi logging host."""

    expected = f"logging host {syslog_ip}"

    output = conn.send_command("show running-config | include logging host")


    if expected in output:

        return {

            "code": "GS-02",

            "item": "syslog",

            "expected": expected,

            "actual": "present",

            "status": "COMPLIANT",

        }

    return {

        "code": "GS-02",

        "item": "syslog",

        "expected": expected,

        "actual": "missing",

        "status": "DRIFT",

    }



def check_loopback(conn, lb_cfg):

    """GS-03: Memeriksa status, IP, dan deskripsi Loopback pada router."""

    lb_name = lb_cfg["name"]

    lb_ip = lb_cfg["ip"]

    lb_mask = lb_cfg["mask"]

    lb_desc = lb_cfg["description"]

    expected = "up + ip + description"


    sh_int = conn.send_command(f"show interface {lb_name}")

    sh_run = conn.send_command(f"show running-config interface {lb_name}")


    if "Invalid input" in sh_int or lb_name.lower() not in sh_run.lower():

        return {

            "code": "GS-03",

            "item": lb_name,

            "expected": expected,

            "actual": "missing",

            "status": "DRIFT",

        }


    issues = []

    run_lines = [line.strip() for line in sh_run.splitlines()]


    if "administratively down" in sh_int.lower() or "shutdown" in run_lines:

        issues.append("shutdown")

    if f"ip address {lb_ip} {lb_mask}" not in sh_run:

        issues.append("wrong ip")

    if f"description {lb_desc}" not in sh_run:

        desc_lines = [

            ln for ln in run_lines if ln.startswith("description ")

        ]

        actual_desc = (

            desc_lines[0].replace("description ", "")

            if desc_lines

            else "missing desc"

        )

        issues.append(f"renamed to {actual_desc}")


    if not issues:

        return {

            "code": "GS-03",

            "item": lb_name,

            "expected": expected,

            "actual": "OK",

            "status": "COMPLIANT",

        }

    return {

        "code": "GS-03",

        "item": lb_name,

        "expected": expected,

        "actual": ", ".join(issues),

        "status": "DRIFT",

    }



def check_vlan(conn, vlan_cfg):

    """GS-04: Memeriksa keberadaan dan nama VLAN kritikal pada switch."""

    vlan_id = str(vlan_cfg["id"])

    vlan_name = vlan_cfg["name"]

    output = conn.send_command(f"show vlan id {vlan_id}")


    if "not found" in output.lower() or "invalid" in output.lower():

        return {

            "code": "GS-04",

            "item": f"VLAN {vlan_id}",

            "expected": vlan_name,

            "actual": "missing",

            "status": "DRIFT",

        }


    for line in output.splitlines():

        parts = line.split()

        if parts and parts[0] == vlan_id:

            found_name = parts[1] if len(parts) > 1 else "unknown"

            if found_name == vlan_name:

                return {

                    "code": "GS-04",

                    "item": f"VLAN {vlan_id}",

                    "expected": vlan_name,

                    "actual": found_name,

                    "status": "COMPLIANT",

                }

            return {

                "code": "GS-04",

                "item": f"VLAN {vlan_id}",

                "expected": vlan_name,

                "actual": f"renamed to {found_name}",

                "status": "DRIFT",

            }


    return {

        "code": "GS-04",

        "item": f"VLAN {vlan_id}",

        "expected": vlan_name,

        "actual": "missing",

        "status": "DRIFT",

    }



def poll_device(dev, policy):

    """Menjalankan 3 pengecekan pada 1 perangkat dalam 1 sesi SSH."""

    xyz = policy["npm_xyz"]

    syslog_ip = policy["syslog_server"]

    name = dev["name"]

    role = dev["role"]


    try:

        with ConnectHandler(**dev["netmiko"]) as conn:

            if not conn.check_enable_mode():

                conn.enable()


            chk_1 = check_hostname(conn, name, xyz)

            chk_2 = check_syslog(conn, syslog_ip)

            if role == "router":

                chk_3 = check_loopback(conn, policy["router_policy"]["loopback"])

            else:

                chk_3 = check_vlan(conn, policy["switch_policy"]["critical_vlan"])


            return name, [chk_1, chk_2, chk_3], None

    except Exception as exc:  # noqa: BLE001

        third_code = "GS-03" if role == "router" else "GS-04"

        third_item = (

            policy["router_policy"]["loopback"]["name"]

            if role == "router"

            else f"VLAN {policy['switch_policy']['critical_vlan']['id']}"

        )

        unreachable_checks = [

            {

                "code": "GS-01",

                "item": "hostname",

                "expected": f"{name}-{xyz}",

                "actual": "unreachable",

                "status": "UNREACHABLE",

            },

            {

                "code": "GS-02",

                "item": "syslog",

                "expected": f"logging host {syslog_ip}",

                "actual": "unreachable",

                "status": "UNREACHABLE",

            },

            {

                "code": third_code,

                "item": third_item,

                "expected": "compliant",

                "actual": "unreachable",

                "status": "UNREACHABLE",

            },

        ]

        return name, unreachable_checks, str(exc)



def poll_all(devices, policy):

    """Melakukan polling paralel ke seluruh perangkat menggunakan thread."""

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:

        futures = [pool.submit(poll_device, dev, policy) for dev in devices]

        return [future.result() for future in futures]



def main():

    """Loop utama pemantauan jaringan (Part 1: Watch)."""

    policy = load_desired_state()

    devices = load_inventory()

    xyz = policy["npm_xyz"]

    interval = policy["guardian"]["poll_interval"]

    csv_file = f"monitoring_log_{xyz}.csv"


    if not os.path.exists(csv_file):

        with open(csv_file, "w", newline="", encoding="utf-8") as file_obj:

            writer = csv.writer(file_obj)

            writer.writerow(

                [

                    "timestamp",

                    "cycle",

                    "device",

                    "code",

                    "item",

                    "expected",

                    "actual",

                    "status",

                    "action",

                ]

            )


    dev_names = ", ".join(dev["name"] for dev in devices)

    print(f"[GUARDIAN-{xyz}] monitoring {dev_names} every {interval}s")


    cycle = 0

    try:

        while True:

            cycle += 1

            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            print(f"\n[{timestamp}] === cycle {cycle} ===")


            start_time = time.time()

            results = poll_all(devices, policy)

            elapsed = time.time() - start_time


            rows_to_write = []

            for dev_name, checks, err in results:

                if err:

                    print(f"[UNREACHABLE] {dev_name}: {err}")

                for chk in checks:

                    if not err:

                        if chk["status"] == "COMPLIANT":

                            print(

                                f"[OK]    {dev_name:<4} "

                                f"{chk['code']} {chk['item']}"

                            )

                        else:

                            print(

                                f"[DRIFT] {dev_name:<4} {chk['code']} "

                                f"{chk['item']}: expected {chk['expected']}, "

                                f"actual {chk['actual']}"

                            )

                    rows_to_write.append(

                        [

                            timestamp,

                            cycle,

                            dev_name,

                            chk["code"],

                            chk["item"],

                            chk["expected"],

                            chk["actual"],

                            chk["status"],

                            "NONE",

                        ]

                    )


            print(f"polled {len(devices)} devices in {elapsed:.1f}s")


            with open(csv_file, "a", newline="", encoding="utf-8") as file_obj:

                writer = csv.writer(file_obj)

                writer.writerows(rows_to_write)


            time.sleep(interval)

    except KeyboardInterrupt:

        print("\n[GUARDIAN] stopped by user.")



if __name__ == "__main__":

    main()


