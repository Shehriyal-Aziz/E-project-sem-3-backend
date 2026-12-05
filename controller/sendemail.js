const nodemailer = require("nodemailer");

const transporter = nodemailer.createTransport({
  service: "gmail",
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS,
  },
});

async function sendResetLink(toEmail, token) {
  try {
    const frontendUrl = process.env.FRONTEND_URL || "http://localhost:5173";
    const link = `${frontendUrl}/reset-password/${token}`;

    await transporter.sendMail({
      from: process.env.EMAIL_USER,
      to: toEmail,
      subject: "Reset Your Password",
      html: `<p>Click the link below to reset your password:</p>
             <a href="${link}">${link}</a>
             <p>This link expires in 10 minutes.</p>`,
    });
  } catch (err) {
    console.error("Failed to send reset email:", err);
    throw new Error("Could not send reset email");
  }
}

module.exports = { sendResetLink };
