package airuntime

// Reclamation waits for local sessions to finish flushing their transcripts
// after task admission and database write leases have been revoked.
func (r *TaskRunner) trackTaskStorage(id int64) func() {
	r.chatMu.Lock()
	if r.storageUsers == nil {
		r.storageUsers = make(map[int64]int)
	}
	r.storageUsers[id]++
	r.chatMu.Unlock()
	return func() {
		r.chatMu.Lock()
		defer r.chatMu.Unlock()
		r.storageUsers[id]--
		if r.storageUsers[id] == 0 {
			delete(r.storageUsers, id)
		}
	}
}
func (r *TaskRunner) TaskStorageInUse(id int64) bool {
	r.chatMu.RLock()
	defer r.chatMu.RUnlock()
	return r.storageUsers[id] > 0
}
