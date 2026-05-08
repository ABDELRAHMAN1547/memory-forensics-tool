from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet


class ReportGenerator:

    def __init__(self, filename):
        self.filename = filename

    def generate(self, analysis_results):

        doc = SimpleDocTemplate(self.filename)
        styles = getSampleStyleSheet()
        elements = []

        title = Paragraph(
            'Memory Forensics Investigation Report',
            styles['Title']
        )

        elements.append(title)
        elements.append(Spacer(1, 12))

        for section, data in analysis_results.items():

            header = Paragraph(section, styles['Heading2'])
            elements.append(header)

            body = Paragraph(str(data), styles['BodyText'])
            elements.append(body)

            elements.append(Spacer(1, 10))

        doc.build(elements)