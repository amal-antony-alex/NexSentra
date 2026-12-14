from reportlab.pdfgen.canvas import Canvas
from reportlab.lib.utils import simpleSplit

pdf=Canvas("docs/Manual-response.pdf", pagesize=(595,842))
pdf.setTitle("NexSentra | Manual incident response")
pdf.setFillColorRGB(.05,.12,.21)
pdf.rect(0,702,595,140,fill=1,stroke=0)
pdf.setFillColorRGB(.5,.93,.83)
pdf.setFont("Helvetica-Bold",11)
pdf.drawString(42,797,"NexSentra    /    SECURITY OPERATIONS    /    SERVICE OUTAGE")
pdf.setFillColorRGB(1,1,1)
pdf.setFont("Helvetica-Bold",26)
pdf.drawString(42,746,"Manual incident response")
y=659
for n,(heading,body) in enumerate([
("Open a restricted incident record","Name the incident lead and scribe. Log the UTC time, severity, source ID, affected assets, reporter and next update time. Preserve original evidence in the approved evidence store. Keep credentials out of the record."),
("Confirm the scope","Check the authoritative security console for the alert, related users, devices and messages. Confirm asset ownership, business impact and any active maintenance. Escalate P1 incidents to the incident commander and executive on-call. Involve privacy and legal for suspected data exposure."),
("Check for actions already in flight","Consult vendor history and the ticket for outstanding requests before repeating any action. Record the intended targets, impact, recovery plan and named approver. Require CISO authorization for production administrator incidents. Escalate if the approver is unavailable."),
("Coordinate containment","Have the authorized endpoint, identity or messaging team perform the approved actions using their vendor runbooks. Record request IDs and independently confirm results. Keep failed or uncertain actions open and notify the incident lead."),
("Review recovery","Confirm remediation, a clean rescan and no recurring evidence. Review endpoint activity for 72 hours, identity for 48 hours and messaging for 24 hours. Obtain release approval and verify service restoration with the owner. Reopen on recurrence."),
("Reconcile after restoration","Compare queued work with provider receipts before restarting dispatch. Backfill decisions, actors and timestamps. Classify the outcome and document lessons for P1 and P2. Rehearse restore and manual response quarterly in staging.")
],1):
    pdf.setFillColorRGB(.04,.32,.35)
    pdf.setFont("Helvetica-Bold",14)
    pdf.drawString(42,y,f"0{n}    {heading}")
    y-=19
    pdf.setFillColorRGB(.1,.16,.24)
    pdf.setFont("Helvetica",11)
    for line in simpleSplit(body,"Helvetica",11,510):
        pdf.drawString(42,y,line)
        y-=14
    y-=21
assert y>25
pdf.setFont("Helvetica",10)
pdf.drawString(42,25,"Internal use     /     Maintain an offline copy with the current on-call directory.                            1 / 1")
pdf.save()
