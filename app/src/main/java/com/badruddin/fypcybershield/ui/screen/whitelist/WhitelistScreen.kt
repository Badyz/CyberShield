package com.badruddin.fypcybershield.ui.screen.whitelist

import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Android
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.badruddin.fypcybershield.data.local.entity.UserWhitelistEntity
import com.badruddin.fypcybershield.domain.model.WhitelistType
import com.badruddin.fypcybershield.ui.theme.CyberBackground
import com.badruddin.fypcybershield.ui.theme.CyberBorder
import com.badruddin.fypcybershield.ui.theme.CyberCyan
import com.badruddin.fypcybershield.ui.theme.CyberGreen
import com.badruddin.fypcybershield.ui.theme.CyberRed
import com.badruddin.fypcybershield.ui.theme.CyberSurface
import com.badruddin.fypcybershield.ui.theme.CyberSurfaceVariant
import com.badruddin.fypcybershield.ui.theme.CyberTextMuted
import com.badruddin.fypcybershield.ui.theme.CyberTextPrimary
import com.badruddin.fypcybershield.ui.theme.CyberTextSecondary
import com.badruddin.fypcybershield.ui.viewmodel.WhitelistViewModel

// ─────────────────────────────────────────────────────────────────────────────
// WhitelistScreen
// ─────────────────────────────────────────────────────────────────────────────

@Composable
fun WhitelistScreen(
    viewModel: WhitelistViewModel = hiltViewModel()
) {
    val entries      by viewModel.entries.collectAsStateWithLifecycle()
    val errorMessage by viewModel.errorMessage.collectAsStateWithLifecycle()

    val snackbarHostState = remember { SnackbarHostState() }
    var showAddDialog     by remember { mutableStateOf(false) }

    LaunchedEffect(errorMessage) {
        if (errorMessage != null) {
            snackbarHostState.showSnackbar(errorMessage!!)
            viewModel.clearError()
        }
    }

    if (showAddDialog) {
        AddWhitelistEntryDialog(
            onConfirm = { identifier, type ->
                viewModel.addEntry(identifier, type)
                showAddDialog = false
            },
            onDismiss = { showAddDialog = false }
        )
    }

    Scaffold(
        containerColor = CyberBackground,
        snackbarHost   = { SnackbarHost(snackbarHostState) },
        floatingActionButton = {
            FloatingActionButton(
                onClick           = { showAddDialog = true },
                containerColor    = CyberCyan,
                contentColor      = CyberBackground
            ) {
                Icon(Icons.Rounded.Add, contentDescription = "Add entry")
            }
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            // ── Top bar ──────────────────────────────────────────────────
            WhitelistTopBar(entryCount = entries.size)

            // ── Content ──────────────────────────────────────────────────
            if (entries.isEmpty()) {
                EmptyWhitelistState()
            } else {
                LazyColumn(
                    modifier       = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(
                        start  = 16.dp,
                        end    = 16.dp,
                        top    = 8.dp,
                        bottom = 80.dp   // fab clearance
                    ),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    items(entries, key = { it.id }) { entry ->
                        WhitelistEntryCard(
                            entry    = entry,
                            onDelete = { viewModel.removeById(entry.id) }
                        )
                    }
                }
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────��───────
// Top bar
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun WhitelistTopBar(entryCount: Int) {
    Row(
        modifier              = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 20.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment     = Alignment.CenterVertically
    ) {
        Column {
            Text(
                text       = "Whitelist",
                color      = CyberTextPrimary,
                fontSize   = 22.sp,
                fontWeight = FontWeight.Bold
            )
            Text(
                text     = "$entryCount entr${if (entryCount != 1) "ies" else "y"} — skipped during scanning",
                color    = CyberTextSecondary,
                fontSize = 12.sp
            )
        }

        Box(
            modifier         = Modifier
                .size(36.dp)
                .clip(CircleShape)
                .background(CyberGreen.copy(alpha = 0.15f)),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                imageVector        = Icons.Rounded.VerifiedUser,
                contentDescription = null,
                tint               = CyberGreen,
                modifier           = Modifier.size(18.dp)
            )
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Entry card
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun WhitelistEntryCard(
    entry: UserWhitelistEntity,
    onDelete: () -> Unit
) {
    val type      = runCatching { WhitelistType.valueOf(entry.type) }.getOrDefault(WhitelistType.APP)
    val typeColor = if (type == WhitelistType.APP) CyberCyan else CyberGreen
    val typeIcon: ImageVector = if (type == WhitelistType.APP) Icons.Rounded.Android else Icons.Rounded.Link

    Row(
        modifier          = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(CyberSurfaceVariant)
            .border(1.dp, CyberBorder.copy(alpha = 0.6f), RoundedCornerShape(12.dp))
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        // Type icon bubble
        Box(
            modifier         = Modifier
                .size(40.dp)
                .clip(CircleShape)
                .background(typeColor.copy(alpha = 0.12f)),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                imageVector        = typeIcon,
                contentDescription = null,
                tint               = typeColor,
                modifier           = Modifier.size(20.dp)
            )
        }

        Spacer(Modifier.width(12.dp))

        Column(modifier = Modifier.weight(1f)) {
            Text(
                text       = entry.identifierString,
                color      = CyberTextPrimary,
                fontSize   = 13.sp,
                fontWeight = FontWeight.Medium,
                maxLines   = 1,
                overflow   = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(3.dp))
            Box(
                modifier         = Modifier
                    .clip(RoundedCornerShape(4.dp))
                    .background(typeColor.copy(alpha = 0.12f))
                    .padding(horizontal = 6.dp, vertical = 2.dp)
            ) {
                Text(
                    text          = type.name,
                    color         = typeColor,
                    fontSize      = 9.sp,
                    fontWeight    = FontWeight.Bold,
                    letterSpacing = 0.5.sp
                )
            }
        }

        Spacer(Modifier.width(4.dp))

        IconButton(
            onClick  = onDelete,
            modifier = Modifier.size(36.dp)
        ) {
            Icon(
                imageVector        = Icons.Rounded.Delete,
                contentDescription = "Remove from whitelist",
                tint               = CyberRed.copy(alpha = 0.7f),
                modifier           = Modifier.size(18.dp)
            )
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Empty state
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun EmptyWhitelistState() {
    Box(
        modifier         = Modifier.fillMaxSize(),
        contentAlignment = Alignment.Center
    ) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            modifier            = Modifier.padding(32.dp)
        ) {
            Icon(
                imageVector        = Icons.Rounded.VerifiedUser,
                contentDescription = null,
                tint               = CyberTextMuted,
                modifier           = Modifier.size(64.dp)
            )
            Spacer(Modifier.height(16.dp))
            Text(
                text       = "Whitelist is empty",
                color      = CyberTextSecondary,
                fontSize   = 16.sp,
                fontWeight = FontWeight.Medium
            )
            Spacer(Modifier.height(6.dp))
            Text(
                text     = "Tap + to add a trusted app or URL",
                color    = CyberTextMuted,
                fontSize = 13.sp
            )
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Add entry dialog
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun AddWhitelistEntryDialog(
    onConfirm: (identifier: String, type: WhitelistType) -> Unit,
    onDismiss: () -> Unit
) {
    var identifier by remember { mutableStateOf("") }
    var selectedType by remember { mutableStateOf(WhitelistType.APP) }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor   = CyberSurface,
        title = {
            Text(
                text       = "Add to Whitelist",
                color      = CyberTextPrimary,
                fontWeight = FontWeight.Bold
            )
        },
        text = {
            Column {
                Text(
                    text     = "Enter a package name (e.g. com.whatsapp) or a URL to exclude from scanning.",
                    color    = CyberTextSecondary,
                    fontSize = 13.sp
                )

                Spacer(Modifier.height(16.dp))

                OutlinedTextField(
                    value         = identifier,
                    onValueChange = { identifier = it },
                    label         = { Text("Package name or URL", fontSize = 13.sp) },
                    singleLine    = true,
                    modifier      = Modifier.fillMaxWidth(),
                    colors        = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor   = CyberCyan,
                        unfocusedBorderColor = CyberBorder,
                        focusedLabelColor    = CyberCyan,
                        unfocusedLabelColor  = CyberTextMuted,
                        cursorColor          = CyberCyan,
                        focusedTextColor     = CyberTextPrimary,
                        unfocusedTextColor   = CyberTextPrimary
                    )
                )

                Spacer(Modifier.height(12.dp))

                Text("Type", color = CyberTextSecondary, fontSize = 12.sp, fontWeight = FontWeight.Medium)

                Spacer(Modifier.height(8.dp))

                Row(verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(
                        selected = selectedType == WhitelistType.APP,
                        onClick  = { selectedType = WhitelistType.APP },
                        colors   = RadioButtonDefaults.colors(selectedColor = CyberCyan, unselectedColor = CyberTextMuted)
                    )
                    Text("App", color = CyberTextPrimary, fontSize = 14.sp)

                    Spacer(Modifier.width(24.dp))

                    RadioButton(
                        selected = selectedType == WhitelistType.URL,
                        onClick  = { selectedType = WhitelistType.URL },
                        colors   = RadioButtonDefaults.colors(selectedColor = CyberCyan, unselectedColor = CyberTextMuted)
                    )
                    Text("URL", color = CyberTextPrimary, fontSize = 14.sp)
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick  = { if (identifier.isNotBlank()) onConfirm(identifier, selectedType) },
                enabled  = identifier.isNotBlank()
            ) {
                Text("Add", color = CyberCyan, fontWeight = FontWeight.Bold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel", color = CyberTextSecondary)
            }
        }
    )
}
