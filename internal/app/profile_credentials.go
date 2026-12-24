package app

import (
	"errors"

	"github.com/egoist/mygo"

	"nelan/internal/store"
)

// commitProfileLocked invalidates credentials before publishing a new identity.
// Keep the old values only in memory so an error writing either store can be
// rolled back without ever including a secret in config.json.
func (s *Service) commitProfileLocked(next store.Config, id string, resetLogin bool, spa *string) (err error) {
	if s.secrets == nil && spa != nil && *spa != "" {
		return errors.New("系统凭据库不可用，无法保存安全码")
	}
	type edit struct {
		key   string
		value []byte // empty means delete
	}
	var edits, undo []edit
	if s.secrets != nil {
		if spa != nil {
			edits = append(edits, edit{id + ".spa", []byte(*spa)})
		}
		if index := s.profileIndex(id); resetLogin && index >= 0 && s.config.Profiles[index].Remember {
			edits = append(edits, edit{id + ".password", nil}, edit{id + ".session", nil})
		}
	}
	apply := func(e edit) error {
		if len(e.value) == 0 {
			return s.secrets.Delete(e.key)
		}
		return s.secrets.Set(e.key, e.value)
	}
	defer func() {
		if err != nil {
			for i := len(undo) - 1; i >= 0; i-- {
				if apply(undo[i]) != nil {
					err = errors.Join(err, errors.New("未能完整还原原有凭据，请检查系统凭据库"))
				}
			}
		}
	}()
	for _, e := range edits {
		old, readErr := s.secrets.Get(e.key)
		if readErr != nil && !errors.Is(readErr, mygo.ErrSecretNotFound) {
			return errors.New("无法读取原有凭据，请检查系统凭据库")
		}
		if len(old) == 0 && len(e.value) == 0 {
			continue
		}
		// A vault operation may update one representation before failing
		// to remove the other. Include that operation in the rollback too.
		undo = append(undo, edit{e.key, old})
		if apply(e) != nil {
			return errors.New("无法更新登录凭据或安全码，请检查系统凭据库")
		}
	}
	previous := s.connections[id]
	if resetLogin {
		delete(s.connections, id)
	}
	if err = s.commitLocked(next); err != nil && resetLogin && previous != nil {
		s.connections[id] = previous
	}
	return err
}
