//go:build race

package kuznec

// raceEnabled сообщает, включён ли детектор гонок. Он заставляет sync.Pool
// случайным образом отбрасывать элементы, поэтому счётчики аллокаций в этом
// случае не имеют смысла.
const raceEnabled = true
