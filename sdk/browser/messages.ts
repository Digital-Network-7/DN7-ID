import {deviceLanguage,type Language} from '../../web/src/languages.ts'
const messages:Record<Language,readonly [string,string,string,string]>={
  'zh-CN':['请先确认退出登录。','全域退出尚未确认，请重试。','当前账号已切换，仅退出原应用会话。','本地调试仅退出当前应用。'],
  'zh-TW':['請先確認登出。','尚未確認是否已從所有應用程式登出，請重試。','目前帳號已切換，只登出原本的應用程式工作階段。','本機偵錯只登出目前的應用程式。'],
  en:['Confirm sign-out first.','Global sign-out is unconfirmed. Please retry.','The account changed. Only the previous app session was ended.','Local development signs out of this app only.'],
  ja:['ログアウトを確認してください。','全アプリのログアウトを確認できません。再試行してください。','アカウントが変わったため、以前のアプリセッションだけを終了しました。','ローカル環境ではこのアプリだけからログアウトします。'],
  ko:['로그아웃을 확인해 주세요.','전체 로그아웃이 확인되지 않았습니다. 다시 시도해 주세요.','계정이 변경되어 이전 앱 세션만 종료했습니다.','로컬 테스트에서는 이 앱에서만 로그아웃됩니다.'],
  fr:['Confirmez la déconnexion.','Déconnexion globale non confirmée. Réessayez.','Le compte a changé. Seule la session précédente de l’application a été fermée.','En local, seule cette application est déconnectée.'],
  de:['Bitte Abmeldung bestätigen.','Globale Abmeldung unbestätigt. Bitte erneut versuchen.','Konto gewechselt. Nur die vorherige App-Sitzung wurde beendet.','Lokal erfolgt die Abmeldung nur in dieser App.'],
  es:['Confirma el cierre de sesión.','No se ha confirmado el cierre global. Vuelve a intentarlo.','La cuenta cambió. Solo se cerró la sesión anterior de la aplicación.','En desarrollo local solo se cierra la sesión de esta aplicación.'],
  pt:['Confirme o fim da sessão.','O fim da sessão global não foi confirmado. Tente novamente.','A conta mudou. Apenas a sessão anterior do aplicativo foi encerrada.','Em ambiente local, apenas a sessão deste aplicativo é encerrada.'],
  ru:['Подтвердите выход.','Выход из всех приложений не подтверждён. Повторите попытку.','Аккаунт изменился. Завершён только предыдущий сеанс приложения.','В локальной среде выход выполняется только из этого приложения.']
}
export const logoutText=(i:0|1|2|3)=>messages[deviceLanguage()][i]

// Keep the upgrade reason readable even if the server sent a different locale.
const upgrade:Record<Language,string>={
  'zh-CN':'请刷新页面后使用最新版 DN7 ID SDK。','zh-TW':'請重新整理頁面以使用最新版 DN7 ID SDK。',
  en:'Refresh this page to load the latest DN7 ID SDK.',ja:'ページを再読み込みして最新の DN7 ID SDK を使用してください。',
  ko:'최신 DN7 ID SDK를 사용하려면 페이지를 새로 고침하세요.',fr:'Actualisez la page pour charger la dernière version du SDK DN7 ID.',
  de:'Aktualisieren Sie die Seite, um das aktuelle DN7 ID SDK zu laden.',es:'Actualiza la página para cargar la última versión del SDK de DN7 ID.',
  pt:'Atualize a página para carregar a versão mais recente do SDK do DN7 ID.',ru:'Обновите страницу, чтобы загрузить последнюю версию DN7 ID SDK.'
}
export const upgradeError=()=>({reason:'sdk_required',message:upgrade[deviceLanguage()]})
