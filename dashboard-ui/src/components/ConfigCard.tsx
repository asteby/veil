import { Shield, Settings } from 'lucide-react';
import { Switch, Button, Badge } from '../lib/metacore';
import { Card, CardHeader, CardTitle, CardContent, IconTile } from './Card';
import { useI18n } from '../hooks/useI18n';
import { useToast } from '../hooks/useToast';
import { setAuto } from '../api';
import type { DashboardState } from '../types';

export function ConfigCard({ state, onChanged }: { state: DashboardState; onChanged: () => void }) {
  const { t, lang, toggle } = useI18n();
  const toast = useToast();
  const a = state.auto;

  async function onToggle(checked: boolean) {
    try {
      await setAuto(checked);
      toast(checked ? t('on') : t('off'));
      onChanged();
    } catch {
      toast(t('wrong'), 'err');
    }
  }

  return (
    <Card aria-labelledby="h-cfg">
      <CardHeader>
        <CardTitle id="h-cfg">
          <Settings className="size-4 text-brand2" />
          {t('config')}
        </CardTitle>
      </CardHeader>

      <CardContent className="flex flex-col divide-y divide-border">
        <div className="flex items-start gap-3.5 pb-5">
          <IconTile className="mt-0.5 size-10">
            <Shield className="size-4.5" />
          </IconTile>
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <strong className="text-sm font-medium">{t('autoCard')}</strong>
              <Badge variant={a.enabled ? 'warning' : 'muted'}>{a.enabled ? t('on') : t('off')}</Badge>
            </div>
            <p className="mt-1 text-sm text-muted-foreground">{t('autoDesc')}</p>
            {a.enabled && a.until && <p className="mt-1 text-sm text-muted-foreground">{`${t('until')} ${a.until.slice(0, 16).replace('T', ' ')}`}</p>}
            {a.kinds.length > 0 && (
              <div className="mt-2 flex flex-wrap gap-1.5">
                {a.kinds.map((k) => (
                  <Badge key={k} variant="outline">
                    {k}
                  </Badge>
                ))}
              </div>
            )}
          </div>
          <Switch checked={a.enabled} onCheckedChange={onToggle} aria-label={t('autoCard')} />
        </div>

        <div className="flex items-start gap-3.5 pt-5">
          <IconTile className="mt-0.5 size-10">
            <Settings className="size-4.5" />
          </IconTile>
          <div className="min-w-0 flex-1">
            <strong className="text-sm font-medium">{t('language')}</strong>
            <p className="mt-1 text-sm text-muted-foreground">{lang === 'es' ? 'Español' : 'English'}</p>
          </div>
          <Button type="button" variant="outline" size="sm" onClick={toggle}>
            {t('lang')}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
