from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet


class PDFReport:

    @staticmethod
    def export(filename, processes, network, malware):

        doc = SimpleDocTemplate(filename)

        styles = getSampleStyleSheet()

        elements = []

        title = Paragraph(
            "Memory Forensics Report",
            styles['Title']
        )

        elements.append(title)

        elements.append(Spacer(1, 20))

        sections = [
            ("Processes", processes),
            ("Network", network),
            ("Malware", malware)
        ]

        for section_name, section_data in sections:

            heading = Paragraph(
                section_name,
                styles['Heading2']
            )

            content = Paragraph(
                str(section_data),
                styles['BodyText']
            )

            elements.append(heading)

            elements.append(Spacer(1, 10))

            elements.append(content)

            elements.append(Spacer(1, 20))

        doc.build(elements)