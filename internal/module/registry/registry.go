package registry

import (
	"maps"

	"github.com/evalab/honeyport/internal/core"
	"github.com/evalab/honeyport/internal/module/ftp"
	"github.com/evalab/honeyport/internal/module/mail"
	"github.com/evalab/honeyport/internal/module/mongo"
	"github.com/evalab/honeyport/internal/module/mysql"
	"github.com/evalab/honeyport/internal/module/postgres"
	"github.com/evalab/honeyport/internal/module/rdp"
	"github.com/evalab/honeyport/internal/module/redis"
	"github.com/evalab/honeyport/internal/module/smb"
	"github.com/evalab/honeyport/internal/module/ssh"
	"github.com/evalab/honeyport/internal/module/vnc"
	"github.com/evalab/honeyport/internal/module/web"
)

func All() (resultMap map[string]core.Factory) {
	factories := web.Registry()
	maps.Copy(factories, ftp.Registry())
	maps.Copy(factories, mail.Registry())
	maps.Copy(factories, mysql.Registry())
	maps.Copy(factories, postgres.Registry())
	maps.Copy(factories, redis.Registry())
	maps.Copy(factories, ssh.Registry())
	maps.Copy(factories, vnc.Registry())

	maps.Copy(factories, mongo.Registry())
	maps.Copy(factories, smb.Registry())
	maps.Copy(factories, rdp.Registry())

	return factories
}
