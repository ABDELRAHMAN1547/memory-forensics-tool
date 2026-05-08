from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer
)

from reportlab.lib.styles import getSampleStyleSheet


class PDFReport:

    @staticmethod
    def export(filename, process_data, network_data, malware_data):

        doc = SimpleDocTemplate(filename)

        styles = getSampleStyleSheet()

        elements = []

        title = Paragraph(
            "Memory Forensics Report",
            styles['Title']
        )

        elements.append(title)
        elements.append(Spacer(1, 20))

        sections = {
            "Processes": process_data,
            "Network": network_data,
            "Malware": malware_data
        }

        for name, data in sections.items():

            heading = Paragraph(name, styles['Heading2'])
            body = Paragraph(str(data), styles['BodyText'])

            elements.append(heading)
            elements.append(body)
            elements.append(Spacer(1, 12))

        doc.build(elements)