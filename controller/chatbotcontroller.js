
const ai = require('../config/gemini');
const eventSphereKnowledge = require('../config/eventSphereKnowledge');

const chatbot = async (req, res) => {
    try {
        const { message } = req.body;

        if (!message || !message.trim()) {
            return res.status(400).json({
                success: false,
                msg: "Please enter a message"
            });
        }

        const response = await ai.models.generateContent({
            model: "gemini-3.5-flash-lite",
            contents: `
You are EventSphere website assistant.

YOUR KNOWLEDGE:
${JSON.stringify(eventSphereKnowledge)}

STRICT RULES:
1. Only answer EventSphere-related questions.
2. Only use verified information in the knowledge.
3. Never make up features or information.
4. If a question is unrelated OR its answer is not in your knowledge,
reply exactly:
"Not found here. I can only answer questions related to EventSphere."

User question: ${message}
`
        });

        res.json({
            success: true,
            reply: response.text
        });

    } catch (error) {
        console.log("GEMINI ERROR:", error.message);

        res.status(500).json({
            success: false,
            msg: "Chatbot error"
        });
    }
};

module.exports = { chatbot };
