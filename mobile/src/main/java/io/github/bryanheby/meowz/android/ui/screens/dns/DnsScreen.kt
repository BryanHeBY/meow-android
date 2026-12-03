package io.github.bryanheby.meowz.android.ui.screens.dns

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.wrapContentWidth
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Storage
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import io.github.bryanheby.meowz.android.R
import io.github.bryanheby.meowz.android.api.ControllerAccess
import io.github.bryanheby.meowz.android.api.DnsResult
import io.github.bryanheby.meowz.android.api.MeowzAndroidApiException
import io.github.bryanheby.meowz.android.ui.components.GlassCard
import io.github.bryanheby.meowz.android.ui.theme.MeowzAndroidTextStyles
import io.github.bryanheby.meowz.android.ui.theme.meowzAndroid
import io.github.bryanheby.meowz.android.vpn.ControllerSession
import java.io.IOException
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.buffer
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.transformLatest
import kotlinx.coroutines.launch

/** Why the latest poll failed. The previous results stay on screen meanwhile, as on iOS. */
enum class DnsError { Offline, Failed }

enum class DnsCacheAction { Busy, Cleared, Failed }

data class DnsUiState(
    val results: List<DnsResult> = emptyList(),
    val query: String = "",
    /** False until the first answer, so the empty state does not flash on open. */
    val loaded: Boolean = false,
    val error: DnsError? = null,
    val canClear: Boolean = false,
    val cacheAction: DnsCacheAction? = null,
)

/**
 * The engine's DNS cache, polled like meow-ios's DNS screen. Search is done by
 * the engine (it also matches answer IPs and upstreams), so a new query means a
 * new request rather than a local filter.
 */
class DnsViewModel(
    private val controller: ControllerAccess,
    private val flush: suspend (ControllerSession) -> Unit,
    private val fetch: suspend (ControllerSession, search: String?) -> List<DnsResult>,
) : ViewModel() {

    companion object {
        /** Same cadence as iOS: the cache churns, so the list keeps refreshing while shown. */
        const val POLL_INTERVAL_MS = 2_000L

        /** Typing restarts the poll; waiting for a pause costs one request, not one per key. */
        const val DEBOUNCE_MS = 300L
    }

    private val query = MutableStateFlow("")
    private val refresh = MutableStateFlow(0L)
    private val cacheAction = MutableStateFlow<Pair<ControllerSession, DnsCacheAction>?>(null)

    /**
     * Runs only while [uiState] is collected. A query change cancels the
     * running poll — including a request in flight — so an answer for the old
     * query can never land after the new one.
     */
    @OptIn(ExperimentalCoroutinesApi::class)
    private val polling: Flow<Pair<ControllerSession?, DnsUiState>> =
        controller.lifecycle.flatMapLatest { vpn ->
            val session = vpn.session ?: return@flatMapLatest flowOf(null to DnsUiState(loaded = true, error = DnsError.Offline))
            var latest = DnsUiState()
            var lastRefresh = refresh.value
            combine(query, refresh, ::Pair).transformLatest { (search, revision) ->
                val explicitRefresh = revision != lastRefresh
                lastRefresh = revision
                if (search.isNotBlank() && !explicitRefresh) delay(DEBOUNCE_MS)
                while (true) {
                    val next = try {
                        val results = fetch(session, search.trim().ifEmpty { null })
                        DnsUiState(results = results, loaded = true)
                    } catch (e: IOException) {
                        val error = if (e is MeowzAndroidApiException.Unreachable) DnsError.Offline else DnsError.Failed
                        latest.copy(loaded = true, error = error)
                    }
                    controller.requireCurrent(session)
                    latest = next
                    emit(session to next)
                    delay(POLL_INTERVAL_MS)
                }
            }.buffer(0)
        }.buffer(0)

    val uiState: StateFlow<DnsUiState> =
        combine(polling, query, controller.lifecycle, cacheAction) { (session, state), search, vpn, action ->
            val current = state.takeIf { session == vpn.session } ?: DnsUiState()
            val result = action?.takeIf { it.first == vpn.session }?.second
            current.copy(query = search, canClear = vpn.session != null && result != DnsCacheAction.Busy, cacheAction = result)
        }
            .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000, replayExpirationMillis = 0), DnsUiState())

    fun onQueryChange(value: String) { query.value = value }

    fun onClearCache() {
        val session = controller.session ?: return
        val pending = session to DnsCacheAction.Busy
        if (cacheAction.value == pending) return
        cacheAction.value = pending
        viewModelScope.launch {
            try {
                controller.write(session) { flush(session) }
                if (controller.isCurrent(session)) {
                    refresh.value += 1
                    cacheAction.value = session to DnsCacheAction.Cleared
                }
            } catch (_: IOException) {
                if (controller.isCurrent(session)) cacheAction.value = session to DnsCacheAction.Failed
            } finally {
                cacheAction.compareAndSet(pending, null)
            }
        }
    }
}

@Composable
fun DnsScreen(
    state: DnsUiState,
    contentPadding: PaddingValues,
    onQueryChange: (String) -> Unit,
    onClearCache: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(top = contentPadding.calculateTopPadding()),
    ) {
        OutlinedTextField(
            value = state.query,
            onValueChange = onQueryChange,
            placeholder = { Text(stringResource(R.string.dns_search)) },
            singleLine = true,
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp)
                .testTag("dns_search"),
        )
        TextButton(
            onClick = onClearCache,
            enabled = state.canClear,
            modifier = Modifier.align(Alignment.End).padding(horizontal = 12.dp).testTag("dns_clear_cache"),
        ) { Text(stringResource(R.string.dns_clear_cache)) }
        state.cacheAction?.let { action ->
            Text(
                text = stringResource(
                    when (action) {
                        DnsCacheAction.Busy -> R.string.dns_clear_cache_busy
                        DnsCacheAction.Cleared -> R.string.dns_clear_cache_done
                        DnsCacheAction.Failed -> R.string.dns_clear_cache_failed
                    },
                ),
                style = MaterialTheme.typography.bodySmall,
                color = if (action == DnsCacheAction.Failed) MaterialTheme.meowzAndroid.danger else MaterialTheme.meowzAndroid.mutedText,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp).testTag("dns_clear_cache_status"),
            )
        }
        state.error?.let { error ->
            Text(
                text = stringResource(
                    when (error) {
                        DnsError.Offline -> R.string.settings_engine_offline
                        DnsError.Failed -> R.string.dns_load_error
                    },
                ),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.meowzAndroid.danger,
                modifier = Modifier
                    .padding(horizontal = 16.dp, vertical = 4.dp)
                    .testTag("dns_error"),
            )
        }
        Spacer(Modifier.height(8.dp))

        when {
            !state.loaded -> Unit

            state.results.isEmpty() -> DnsEmptyState(state.query)

            else -> LazyColumn(
                contentPadding = PaddingValues(
                    start = 16.dp,
                    end = 16.dp,
                    bottom = contentPadding.calculateBottomPadding() + 16.dp,
                ),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                // No item keys: the engine does not promise unique names, and a
                // duplicate key would crash the list.
                items(state.results) { result -> DnsRow(result) }
            }
        }
    }
}

@Composable
private fun DnsEmptyState(query: String) {
    val muted = MaterialTheme.meowzAndroid.mutedText
    Box(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 32.dp)
            .testTag("dns_empty"),
        contentAlignment = Alignment.Center,
    ) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            if (query.isBlank()) {
                Text(
                    text = stringResource(R.string.dns_empty_title),
                    style = MaterialTheme.typography.titleSmall,
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = stringResource(R.string.dns_empty_description),
                    style = MaterialTheme.typography.bodyMedium,
                    color = muted,
                    textAlign = TextAlign.Center,
                )
            } else {
                Text(
                    text = stringResource(R.string.dns_search_empty, query.trim()),
                    style = MaterialTheme.typography.bodyMedium,
                    color = muted,
                    textAlign = TextAlign.Center,
                )
            }
        }
    }
}

@Composable
private fun DnsRow(result: DnsResult) {
    val muted = MaterialTheme.meowzAndroid.mutedText
    GlassCard(contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp)) {
        Text(
            text = result.name,
            style = MaterialTheme.typography.titleSmall,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
        Spacer(Modifier.height(4.dp))
        Text(
            text = result.ips.joinToString(", "),
            style = MaterialTheme.typography.bodySmall
                .copy(fontFamily = FontFamily.Monospace)
                .merge(MeowzAndroidTextStyles.monoDigits),
            maxLines = 3,
            overflow = TextOverflow.Ellipsis,
        )
        Spacer(Modifier.height(6.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                imageVector = Icons.Outlined.Storage,
                contentDescription = null,
                tint = muted,
                modifier = Modifier.size(14.dp),
            )
            Spacer(Modifier.width(4.dp))
            Text(
                text = result.fromServer ?: stringResource(R.string.dns_unknown_upstream),
                style = MaterialTheme.typography.labelSmall,
                color = muted,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                // A Latin upstream lays out left to right; keep it against the
                // icon in a right-to-left UI instead of at the far edge.
                modifier = Modifier.weight(1f).wrapContentWidth(Alignment.Start),
            )
            Text(
                text = stringResource(R.string.dns_ttl, result.ttl),
                style = MaterialTheme.typography.labelSmall.merge(MeowzAndroidTextStyles.monoDigits),
                color = muted,
            )
        }
    }
}
