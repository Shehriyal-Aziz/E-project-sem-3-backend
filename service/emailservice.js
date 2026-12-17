const nodemailer = require("nodemailer");

function sendemail(useremail, subject, message, callback, attachments) {
  // transporter is created and used inside this same function
  const transporter = nodemailer.createTransport({
    host: "smtp.gmail.com",
    port: 587,
    secure: false,
    auth: {
      user: process.env.EMAIL_USER,
      pass: process.env.EMAIL_PASS
    }
    
  });



  const mail = {
    from: process.env.EMAIL_USER,
    to: useremail,
    subject: subject,
    html: message
  };

  // only add attachments when they are given
  if (attachments) {
    mail.attachments = attachments;
  }

  // callback receives the error if sending fails
  transporter.sendMail(mail, callback);
}

module.exports = sendemail;