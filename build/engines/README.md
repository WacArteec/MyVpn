# Движки

`go.mod` здесь существует ровно для одного: закрепить сборку `olcrtc` на коммите
форка, где есть провайдер `ktalk`. В апстриме (`openlibrecommunity/olcrtc`) и в
релизах этого провайдера нет, поэтому `replace` указывает на
`ghostlane-project/olcrtc` и конкретный SHA ветки `feat/ktalk-engine`.

Обновление: поменять SHA в `replace`, выполнить `go mod tidy` в этом каталоге,
пересобрать образ. `hysteria` качается готовым бинарём в Dockerfile.
