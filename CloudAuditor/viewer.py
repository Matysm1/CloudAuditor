import json, os, subprocess, sys, threading
import tkinter as tk
from tkinter import ttk, messagebox

HERE = os.path.dirname(os.path.abspath(__file__))
REPORT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "report.json")
NOWIN = 0x08000000
RG, ST, NSG = "rg-auditor-test", "auditortest12345", "web-nsg"

BREAK = [
    f"az group create --name {RG} --location francecentral",
    f"az storage account create --name {ST} --resource-group {RG} --location spaincentral --sku Standard_LRS --allow-blob-public-access true --https-only false",
    f"az network nsg create --resource-group {RG} --name {NSG} --location spaincentral",
    f'az network nsg rule create --resource-group {RG} --nsg-name {NSG} --name allow-ssh --priority 100 --access Allow --direction Inbound --protocol Tcp --destination-port-ranges 22 --source-address-prefixes "*"',
]
FIX = [
    f"az storage account update --name {ST} --resource-group {RG} --allow-blob-public-access false --https-only true",
    f"az network nsg rule delete --resource-group {RG} --nsg-name {NSG} --name allow-ssh",
]
DELETE = [f"az group delete --name {RG} --yes"]
LIGHT = {"Critical": "#ffcdd2", "High": "#ffe0b2", "Medium": "#fff9c4", "Low": "#c8e6c9"}


def run(cmd, shell=False):
    return subprocess.run(cmd, shell=shell, cwd=HERE, stdin=subprocess.DEVNULL,
                          capture_output=True, creationflags=NOWIN)


def sh(cmd):
    run(cmd, shell=True)


def rescan():
    r = run(["python", os.path.join(HERE, "collect.py")])
    open(os.path.join(HERE, "collect.log"), "wb").write(r.stderr)
    run([os.path.join(HERE, "CloudAuditor.exe"), "inventory.json", "--no-viewer"])


def load():
    try:
        with open(REPORT, encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        status.set(f"Cannot read report: {e}")
        return
    findings = data.get("Findings", [])
    info.config(text=f"Scanned: {data.get('ScannedAt', '')}  |  Source: {data.get('Source', '')}")
    for sev, lbl in counts.items():
        lbl.config(text=str(sum(1 for f in findings if f["Severity"] == sev)))
    tree.delete(*tree.get_children())
    for f in findings:
        tree.insert("", "end", tags=(f["Severity"],),
                    values=(f["Severity"], f["Title"], f["Resource"], f["Fix"]))
    empty.config(text="" if findings else "No issues found.")


def work(cmds, text):
    def job():
        for c in cmds:
            sh(c)
        rescan()
        root.after(0, done)
    for b in buttons:
        b.state(["disabled"])
    status.set(text)
    threading.Thread(target=job, daemon=True).start()


def done():
    load()
    status.set("Done")
    for b in buttons:
        b.state(["!disabled"])


def delete_all():
    if messagebox.askyesno("Delete", f"Delete resource group {RG} and everything in it?"):
        work(DELETE, "Deleting...")


root = tk.Tk()
root.title("Cloud Misconfiguration Auditor")
root.geometry("1050x560")

ttk.Label(root, text="Cloud Misconfiguration Audit", font=("Segoe UI", 16, "bold")).pack(anchor="w", padx=12, pady=(12, 0))
info = ttk.Label(root)
info.pack(anchor="w", padx=12)

bar = ttk.Frame(root)
bar.pack(fill="x", padx=12, pady=8)
buttons = [
    ttk.Button(bar, text="Rescan", command=lambda: work([], "Scanning...")),
    ttk.Button(bar, text="Break (create insecure)", command=lambda: work(BREAK, "Creating insecure resources...")),
    ttk.Button(bar, text="Fix", command=lambda: work(FIX, "Fixing...")),
    ttk.Button(bar, text="Delete all", command=delete_all),
]
for b in buttons:
    b.pack(side="left", padx=(0, 6))
status = tk.StringVar()
ttk.Label(bar, textvariable=status).pack(side="left", padx=10)

cards = ttk.Frame(root)
cards.pack(fill="x", padx=8, pady=4)
counts = {}
for sev in LIGHT:
    card = tk.Frame(cards, bg="white")
    card.pack(side="left", expand=True, fill="x", padx=4)
    counts[sev] = tk.Label(card, text="0", bg="white", font=("Segoe UI", 20, "bold"))
    counts[sev].pack()
    tk.Label(card, text=sev, bg="white").pack(pady=(0, 6))

tree = ttk.Treeview(root, columns=("s", "i", "r", "f"), show="headings")
for col, title, width in [("s", "Severity", 80), ("i", "Issue", 260), ("r", "Resource", 300), ("f", "Fix", 340)]:
    tree.heading(col, text=title)
    tree.column(col, width=width, anchor="w")
for sev, color in LIGHT.items():
    tree.tag_configure(sev, background=color)
tree.pack(fill="both", expand=True, padx=12, pady=(4, 0))
empty = ttk.Label(root, font=("Segoe UI", 12, "bold"))
empty.pack(pady=8)

load()
root.mainloop()