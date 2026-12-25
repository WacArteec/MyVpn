package bot

// Подмножество типов Bot API, которое бот читает и пишет.

type update struct {
	ID            int64          `json:"update_id"`
	Message       *message       `json:"message"`
	CallbackQuery *callbackQuery `json:"callback_query"`
}

type message struct {
	ID   int64   `json:"message_id"`
	From *sender `json:"from"`
	Chat *chat   `json:"chat"`
	Text string  `json:"text"`
}

type callbackQuery struct {
	ID      string   `json:"id"`
	From    *sender  `json:"from"`
	Message *message `json:"message"`
	Data    string   `json:"data"`
}

type chat struct {
	ID   int64  `json:"id"`
	Type string `json:"type"`
}

type sender struct {
	ID       int64  `json:"id"`
	IsBot    bool   `json:"is_bot"`
	Username string `json:"username"`
}

type keyboard struct {
	Rows [][]button `json:"inline_keyboard"`
}

// add дописывает ряд кнопок, пустые ряды Telegram не принимает.
func (k *keyboard) add(row ...button) {
	if len(row) > 0 {
		k.Rows = append(k.Rows, row)
	}
}

type button struct {
	Text string `json:"text"`
	Data string `json:"callback_data"`
}

type botCommand struct {
	Command     string `json:"command"`
	Description string `json:"description"`
}
