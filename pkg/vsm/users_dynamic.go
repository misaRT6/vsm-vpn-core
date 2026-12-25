package vsm

// Инкрементальные O(1) мутации пользователей (VSM v4, WAL-путь панели).
//
// Полный UpdateConfig пересобирает реестр и весь список пользователей — на
// 60k юзеров это десятки миллисекунд. CRUD панели через WAL Store вызывает
// эти методы: один пользователь = одна мутация map-индекса + одна WAL-запись.

import (
	"time"

	"vsm-core/pkg/proto"
)

// UpsertUserHot добавляет или обновляет одного пользователя за O(1):
// реестр (O(1) индексы byID/byName) + срез конфига, без пересборки реестра.
// Отключённый/просроченный пользователь кикается немедленно.
func (s *EdgeServer) UpsertUserHot(u proto.UserConfig) error {
	if err := s.userReg.Upsert(u); err != nil {
		return err
	}
	s.cfgMu.Lock()
	found := false
	for i := range s.cfg.Users {
		if s.cfg.Users[i].Name == u.Name {
			s.cfg.Users[i] = u
			found = true
			break
		}
	}
	if !found {
		s.cfg.Users = append(s.cfg.Users, u)
	}
	s.cfgMu.Unlock()

	// Немедленная отсечка, если пользователь выключен или просрочен.
	nowSec := time.Now().Unix()
	enabled := u.Enabled == nil || *u.Enabled
	if !enabled || (u.ExpiresAt > 0 && nowSec > u.ExpiresAt) {
		s.KickUserSessions(u.Name)
	}
	return nil
}

// DeleteUserHot удаляет пользователя за O(1) (реестр + срез конфига) и кикает его сессии.
func (s *EdgeServer) DeleteUserHot(name string) {
	s.userReg.Delete(name)
	s.cfgMu.Lock()
	for i := range s.cfg.Users {
		if s.cfg.Users[i].Name == name {
			s.cfg.Users = append(s.cfg.Users[:i], s.cfg.Users[i+1:]...)
			break
		}
	}
	s.cfgMu.Unlock()
	s.KickUserSessions(name)
}

// UserCount — число пользователей в конфиге (телеметрия панели).
func (s *EdgeServer) UserCount() int {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return len(s.cfg.Users)
}

// Registry — доступ к реестру пользователей (панель/тесты: проверка дельт кластера).
func (s *EdgeServer) Registry() *proto.UserRegistry { return s.userReg }
