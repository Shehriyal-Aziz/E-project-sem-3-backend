var PDFDocument = require("pdfkit");

function buildTicketPdf(data) {
  return new Promise((resolve, reject) => {
    var id = data.id;
    var expo = data.expo;
    var user = data.user;
    var registration = data.registration;

    var doc = new PDFDocument({ size: "A5", margin: 40 });
    var chunks = [];

    doc.on("data", (chunk) => {
      chunks.push(chunk);
    });
    doc.on("end", () => {
      resolve(Buffer.concat(chunks));
    });
    doc.on("error", (error) => {
      reject(error);
    });

    doc.fontSize(20).text("EXHIBITION TICKET", { align: "center" });
    doc.moveDown();
    doc.fontSize(16).text(expo.title, { align: "center" });
    doc.moveDown();
    doc.fontSize(12);
    doc.text("Ticket No: " + id);
    doc.text("Name: " + user.name);
    doc.text("Email: " + user.email);
    doc.text("Venue: " + expo.venue);
    doc.text("Booth No: " + expo.boothNumber);
    doc.text("From: " + new Date(expo.startDate).toDateString());
    doc.text("To: " + new Date(expo.endDate).toDateString());

    if (expo.expoType === "paid") {
      doc.text("Price: " + expo.currency + " " + expo.amount);
    } else {
      doc.text("Price: Free");
    }

    doc.text("Registration status: " + registration.status);
    doc.end();
  });
}


function sendApprovedEmail(registration, expo, user, callback) {
  var price = expo.expoType === "paid" ? expo.currency + " " + expo.amount : "Free";

  var subject = "Registration APPROVED: " + expo.title;

  var message =
    "<p>Dear " + (user.name || user.email) + ",</p>" +
    "<p>Good news! Your registration for <b>" + expo.title + "</b> is " +
    "<b style='color:green;'>APPROVED</b>.</p>" +
    "<h3>Exhibition details</h3>" +
    "<table cellpadding='6' style='border-collapse:collapse;'>" +
      "<tr><td><b>Exhibition</b></td><td>" + expo.title + "</td></tr>" +
      "<tr><td><b>Description</b></td><td>" + (expo.description || "-") + "</td></tr>" +
      "<tr><td><b>Venue</b></td><td>" + (expo.venue || "-") + "</td></tr>" +
      "<tr><td><b>Booth No</b></td><td>" + (expo.boothNumber || "-") + "</td></tr>" +
      "<tr><td><b>Start date</b></td><td>" + new Date(expo.startDate).toDateString() + "</td></tr>" +
      "<tr><td><b>End date</b></td><td>" + new Date(expo.endDate).toDateString() + "</td></tr>" +
      "<tr><td><b>Type</b></td><td>" + (expo.expoType || "-") + "</td></tr>" +
      "<tr><td><b>Price</b></td><td>" + price + "</td></tr>" +
      "<tr><td><b>Registration ID</b></td><td>" + registration._id + "</td></tr>" +
      "<tr><td><b>Registration status</b></td><td>approved</td></tr>" +
    "</table>" +
    "<p>Your ticket is attached as a PDF. Please bring it (printed or on your phone) to the event.</p>";

  // the ticket PDF shows the new status
  var ticketData = {
    id: String(registration._id),
    expo: expo,
    user: user,
    registration: { status: "approved" }
  };

  buildTicketPdf(ticketData).then(
    (pdf) => {
      var attachments = [
        {
          filename: "ticket-" + registration._id + ".pdf",
          content: pdf,
          contentType: "application/pdf"
        }
      ];
      sendemail(user.email, subject, message, callback, attachments);
    },
    () => {
      // if the PDF fails, still send the email without the attachment
      sendemail(user.email, subject, message, callback);
    }
  );
}

module.exports = { buildTicketPdf, sendApprovedEmail };