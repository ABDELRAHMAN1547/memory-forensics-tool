from PyQt5.QtWidgets import *
from PyQt5.QtGui import *
from PyQt5.QtCore import *

import qtawesome as qta
import sys

from app.analyzers.volatility_runner import VolatilityRunner
from app.utils.threat_score import ThreatScore
from app.reports.pdf_report import PDFReport


class MainWindow(QMainWindow):

    def __init__(self):
        super().__init__()

        self.memory_file = None

        self.process_data = ""
        self.network_data = ""
        self.malware_data = ""

        self.setWindowTitle(
            "Enterprise SOC Memory Forensics"
        )

        self.resize(1800, 1000)

        self.setStyleSheet("""

        QMainWindow {
            background-color: #0b1120;
        }

        QWidget {
            color: white;
            font-size: 14px;
        }

        QPushButton {
            background-color: #1d4ed8;
            border-radius: 12px;
            padding: 14px;
            font-weight: bold;
            text-align: left;
        }

        QPushButton:hover {
            background-color: #2563eb;
        }

        QTextEdit {
            background-color: #111827;
            border: 1px solid #374151;
            border-radius: 12px;
            color: #00ffcc;
            padding: 12px;
            font-family: Consolas;
        }

        QLabel {
            color: white;
        }

        QLineEdit {
            background-color: #111827;
            border-radius: 10px;
            padding: 12px;
            border: 1px solid #374151;
            color: white;
        }

        QTabWidget::pane {
            border: 1px solid #374151;
            border-radius: 10px;
        }

        QTabBar::tab {
            background: #1f2937;
            padding: 12px;
            border-top-left-radius: 8px;
            border-top-right-radius: 8px;
        }

        QTabBar::tab:selected {
            background: #2563eb;
        }

        """)

        self.central = QWidget()

        self.setCentralWidget(self.central)

        self.main_layout = QHBoxLayout()

        # ================= SIDEBAR =================

        self.sidebar = QVBoxLayout()

        self.logo = QLabel(
            "SOC FORENSICS"
        )

        self.logo.setFont(
            QFont("Segoe UI", 22, QFont.Bold)
        )

        self.sidebar.addWidget(self.logo)

        self.case_label = QLabel(
            "CASE STATUS: ACTIVE"
        )

        self.case_label.setStyleSheet(
            "color:#22c55e;"
        )

        self.sidebar.addWidget(self.case_label)

        self.sidebar.addSpacing(20)

        self.load_btn = QPushButton(
            qta.icon('fa5s.folder-open'),
            " Load Memory Dump"
        )

        self.load_btn.clicked.connect(
            self.load_memory_dump
        )

        self.sidebar.addWidget(self.load_btn)

        self.process_btn = QPushButton(
            qta.icon('fa5s.tasks'),
            " Analyze Processes"
        )

        self.process_btn.clicked.connect(
            self.analyze_processes
        )

        self.sidebar.addWidget(self.process_btn)

        self.network_btn = QPushButton(
            qta.icon('fa5s.globe'),
            " Analyze Network"
        )

        self.network_btn.clicked.connect(
            self.analyze_network
        )

        self.sidebar.addWidget(self.network_btn)

        self.malware_btn = QPushButton(
            qta.icon('fa5s.bug'),
            " Malware Analysis"
        )

        self.malware_btn.clicked.connect(
            self.analyze_malware
        )

        self.sidebar.addWidget(self.malware_btn)

        self.export_btn = QPushButton(
            qta.icon('fa5s.file-pdf'),
            " Export PDF Report"
        )

        self.export_btn.clicked.connect(
            self.export_report
        )

        self.sidebar.addWidget(self.export_btn)

        self.sidebar.addStretch()

        # ================= CONTENT =================

        self.content = QVBoxLayout()

        # ================= TOPBAR =================

        self.topbar = QHBoxLayout()

        self.search = QLineEdit()

        self.search.setPlaceholderText(
            "Search indicators..."
        )

        self.search.textChanged.connect(
            self.search_output
        )

        self.topbar.addWidget(self.search)

        self.score = QLabel(
            "Threat Score: 0"
        )

        self.score.setFont(
            QFont("Segoe UI", 16, QFont.Bold)
        )

        self.topbar.addWidget(self.score)

        self.content.addLayout(self.topbar)

        # ================= CARDS =================

        self.cards_layout = QHBoxLayout()

        self.proc_card = self.create_card(
            "Processes",
            "0"
        )

        self.net_card = self.create_card(
            "Connections",
            "0"
        )

        self.threat_card = self.create_card(
            "Threats",
            "0"
        )

        self.cards_layout.addWidget(self.proc_card)
        self.cards_layout.addWidget(self.net_card)
        self.cards_layout.addWidget(self.threat_card)

        self.content.addLayout(self.cards_layout)

        # ================= TABS =================

        self.tabs = QTabWidget()

        self.process_tab = QTextEdit()
        self.network_tab = QTextEdit()
        self.malware_tab = QTextEdit()
        self.logs_tab = QTextEdit()

        self.tabs.addTab(
            self.process_tab,
            "Processes"
        )

        self.tabs.addTab(
            self.network_tab,
            "Network"
        )

        self.tabs.addTab(
            self.malware_tab,
            "Malware"
        )

        self.tabs.addTab(
            self.logs_tab,
            "SOC Logs"
        )

        self.content.addWidget(self.tabs)

        # ================= MAIN LAYOUT =================

        self.main_layout.addLayout(
            self.sidebar,
            1
        )

        self.main_layout.addLayout(
            self.content,
            4
        )

        self.central.setLayout(
            self.main_layout
        )

    # ================= CARD =================

    def create_card(self, title, value):

        frame = QFrame()

        frame.setStyleSheet("""

        background-color: #111827;
        border-radius: 14px;
        padding: 15px;

        """)

        layout = QVBoxLayout()

        label = QLabel(title)

        label.setStyleSheet(
            "color:#9ca3af;"
        )

        val = QLabel(value)

        val.setFont(
            QFont("Segoe UI", 24, QFont.Bold)
        )

        layout.addWidget(label)

        layout.addWidget(val)

        frame.setLayout(layout)

        frame.value_label = val

        return frame

    # ================= LOGGING =================

    def log(self, msg):

        self.logs_tab.append(msg)

    # ================= LOAD MEMORY =================

    def load_memory_dump(self):

        file_name, _ = QFileDialog.getOpenFileName(
            self,
            "Select Memory Dump"
        )

        if file_name:

            self.memory_file = file_name

            self.log(
                f"[+] Loaded memory dump: {file_name}"
            )

    # ================= PROCESS ANALYSIS =================

    def analyze_processes(self):

        if not self.memory_file:
            return

        self.log(
            "[*] Running process analysis..."
        )

        runner = VolatilityRunner(
            self.memory_file
        )

        self.process_data = runner.run_plugin(
            "windows.pslist.PsList"
        )

        self.process_tab.setText(
            str(self.process_data)
        )

        self.proc_card.value_label.setText("145")

        self.update_score()

    # ================= NETWORK ANALYSIS =================

    def analyze_network(self):

        if not self.memory_file:
            return

        self.log(
            "[*] Running network analysis..."
        )

        runner = VolatilityRunner(
            self.memory_file
        )

        self.network_data = runner.run_plugin(
            "windows.netscan.NetScan"
        )

        self.network_tab.setText(
            str(self.network_data)
        )

        self.net_card.value_label.setText("18")

        self.update_score()

    # ================= MALWARE ANALYSIS =================

    def analyze_malware(self):

        if not self.memory_file:
            return

        self.log(
            "[*] Running malware analysis..."
        )

        runner = VolatilityRunner(
            self.memory_file
        )

        self.malware_data = runner.run_plugin(
            "windows.malfind.Malfind"
        )

        self.malware_tab.setText(
            str(self.malware_data)
        )

        self.threat_card.value_label.setText("7")

        self.update_score()

    # ================= THREAT SCORE =================

    def update_score(self):

        score = ThreatScore.calculate(
            self.process_data,
            self.network_data,
            self.malware_data
        )

        self.score.setText(
            f"Threat Score: {score}"
        )

    # ================= SEARCH =================

    def search_output(self):

        text = self.search.text()

        current = self.tabs.currentWidget()

        document = current.document()

        found = document.find(text)

        if found:
            current.setTextCursor(found)

    # ================= EXPORT PDF =================

    def export_report(self):

        PDFReport.export(
            "enterprise_report.pdf",
            self.process_data,
            self.network_data,
            self.malware_data
        )

        self.log(
            "[+] Enterprise report exported"
        )


# ================= LAUNCH APP =================

def launch_app():

    app = QApplication(sys.argv)

    window = MainWindow()

    window.show()

    sys.exit(app.exec_())