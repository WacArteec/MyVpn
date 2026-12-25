package bot

import (
	"fmt"

	"git.cu3rd.ru/cu3rd/vpn/modules/setting"
)

// Тексты уходят с parse_mode=HTML: всё пользовательское экранируется.
const (
	TEXT_WELCOME = "Привет! Это бот VPN-панели: устройства, конфиги и трафик."
	TEXT_HELP    = "/devices — мои устройства и конфиги\n" +
		"/new [название] — добавить устройство\n" +
		"/revoke — отозвать устройство\n" +
		"/traffic — трафик за сутки или неделю\n" +
		"/link — статус привязки\n" +
		"/help — эта справка"
	TEXT_UNKNOWN        = "Не понял. Список команд: /help"
	TEXT_PRIVATE_ONLY   = "Бот работает только в личных сообщениях."
	TEXT_BLOCKED        = "Аккаунт заблокирован. Обратитесь к администратору."
	TEXT_FAILURE        = "Что-то пошло не так. Попробуйте ещё раз чуть позже."
	TEXT_CANCELLED      = "Отменено."
	TEXT_STALE_BUTTON   = "Кнопка устарела."
	TEXT_STALE_NEW      = "Кнопка устарела, начните заново: /new"
	TEXT_BAD_CODE       = "Код не подошёл: он неверный, просрочен или уже использован."
	TEXT_TOO_MANY_CODES = "Слишком много неудачных попыток. Подождите 10 минут."
	TEXT_BAD_LABEL      = "Название устройства — не длиннее 64 символов."
	TEXT_NO_DEVICES     = "Устройств пока нет. Добавить: /new"
	TEXT_NO_ENDPOINTS   = "Сейчас нет доступных конфигураций. Обратитесь к администратору."
	TEXT_NO_SUCH_DEVICE = "Устройство не найдено или уже отозвано."
)

// notLinkedText объясняет, где взять код привязки.
func notLinkedText() string {
	where := "в панели, раздел «Аккаунт» → Telegram"
	if setting.AppURL != "" {
		where += ": " + escape(setting.AppURL+"/account")
	}
	return "Чат не привязан к аккаунту. Получите одноразовый код " + where +
		"\nЗатем отправьте сюда: <code>/start КОД</code>"
}

func limitText(limit int64) string {
	return fmt.Sprintf("Достигнут лимит устройств (%d). Отзовите ненужное: /revoke", limit)
}
