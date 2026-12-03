# -*- coding: utf-8 -*-
# Made by Erfan
from kivy.app import App
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.label import Label
from kivy.uix.button import Button
from kivy.uix.textinput import TextInput
from kivy.uix.scrollview import ScrollView
from kivy.clock import Clock
import socket, ssl, ipaddress, random, threading
from concurrent.futures import ThreadPoolExecutor, as_completed

CF_RANGES = ["173.245.48.0/20","103.21.244.0/22","103.22.200.0/22","103.31.4.0/22",
             "141.101.64.0/18","108.162.192.0/18","190.93.240.0/20","188.114.96.0/20",
             "197.234.240.0/22","198.41.128.0/17","162.158.0.0/15","104.16.0.0/13",
             "104.24.0.0/14","172.64.0.0/13","131.0.72.0/22"]
TLS_PORTS = {443, 2053, 2083, 2087, 2096, 8443}
SAMPLE, MAXTOTAL, CONC, TIMEOUT, PROBES = 20, 300, 25, 1.5, 2


def sample_ips(net, count):
    if net.prefixlen <= 30:
        pool = range(int(net.network_address) + 1, int(net.broadcast_address))
        return [str(ipaddress.IPv4Address(i)) for i in random.sample(pool, min(count, len(pool)))]
    return [str(a) for a in net.hosts()] or [str(net.network_address)]


def probe(ip, port, sni):
    lat = []
    for _ in range(PROBES):
        t0 = time.perf_counter()
        try:
            with socket.create_connection((ip, port), timeout=TIMEOUT) as s:
                if port in TLS_PORTS:
                    with ssl.create_default_context().wrap_socket(s, server_hostname=sni) as ts:
                        pass
                lat.append((time.perf_counter() - t0) * 1000)
        except Exception:
            pass
    return {"ip": ip, "ping": round(sum(lat) / len(lat), 1)} if lat else None


import time  # noqa: E402


class UI(BoxLayout):
    def __init__(self, **kw):
        super().__init__(orientation="vertical", padding=10, spacing=6, **kw)
        self.add_widget(Label(text="[b]Erfan Clean IP[/b]\nCloudflare scanner for BPB",
                              markup=True, size_hint_y=None, height=56))
        self.add_widget(Label(text="SNI / BPB domain:", size_hint_y=None, height=22))
        self.domain = TextInput(text="speed.cloudflare.com", multiline=False, size_hint_y=None, height=42)
        self.add_widget(self.domain)
        self.add_widget(Label(text="Port:", size_hint_y=None, height=22))
        self.port = TextInput(text="443", multiline=False, size_hint_y=None, height=42)
        self.add_widget(self.port)
        self.btn = Button(text="Start Scan", size_hint_y=None, height=50)
        self.btn.bind(on_press=self.start)
        self.add_widget(self.btn)
        self.status = Label(text="Ready", size_hint_y=None, height=28)
        self.add_widget(self.status)
        scroll = ScrollView()
        self.res = Label(text="", size_hint_y=None, markup=True, halign="left")
        self.res.bind(texture_size=self.res.setter("size"))
        scroll.add_widget(self.res)
        self.add_widget(scroll)
        self.add_widget(Label(text="Made by Erfan", size_hint_y=None, height=30, color=(0.3, 0.8, 1, 1)))

    def start(self, *a):
        self.btn.disabled = True
        self.res.text = "Scanning..."
        threading.Thread(target=self.scan, daemon=True).start()

    def _status(self, dt, msg):
        self.status.text = msg

    def scan(self):
        sni = self.domain.text.strip() or "speed.cloudflare.com"
        try:
            port = int(self.port.text.strip() or 443)
        except ValueError:
            port = 443
        ips = []
        for c in CF_RANGES:
            ips += sample_ips(ipaddress.ip_network(c), SAMPLE)
        random.shuffle(ips)
        ips = ips[:MAXTOTAL]
        results, done = [], 0
        with ThreadPoolExecutor(max_workers=CONC) as ex:
            futs = [ex.submit(probe, ip, port, sni) for ip in ips]
            for f in as_completed(futs):
                done += 1
                r = f.result()
                if r:
                    results.append(r)
                if done % 20 == 0:
                    msg = f"Progress {done}/{len(ips)} | clean {len(results)}"
                    Clock.schedule_once(lambda dt, m=msg: self._status(dt, m), 0)
        results.sort(key=lambda x: x["ping"])
        text = "\n".join(f"{i}. {r['ip']}   {r['ping']} ms" for i, r in enumerate(results[:30], 1)) or "No clean IP found"
        Clock.schedule_once(lambda dt: self.finish(text, len(results)), 0)

    def finish(self, text, n):
        self.res.text = text
        self.status.text = f"Done: {n} clean IPs"
        self.btn.disabled = False


class ErfanApp(App):
    def build(self):
        self.title = "Erfan Clean IP - Made by Erfan"
        return UI()


if __name__ == "__main__":
    ErfanApp().run()