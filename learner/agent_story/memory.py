"""Keep a conversation while this BarryBot process is running."""


class Conversation:
    def __init__(self):
        self.messages = []

    def add_user(self, prompt):
        self.messages.append({"role": "user", "content": prompt})

    def add_assistant(self, reply):
        self.messages.append({"role": "assistant", "content": reply})

    def context(self):
        return list(self.messages)
