mod analyze;
mod archive;
mod batch;
mod diff;
mod hash;
mod inspect;
mod mount;
mod par2;
mod sfx;
mod shell;
mod sign;
mod sm2;
mod split;
mod template;
mod update_manifest;
mod vault;

use anyhow::Result;
use hyperzip_core::types::CancelToken;
use hyperzip_win::cpu::CoreMode;

use crate::bench::{run_builtin_benchmark, BenchOptions};
use crate::cli::args::Cli;
use crate::cli::commands::Commands;

pub(crate) fn run(cli: Cli) -> Result<()> {
    let json_mode = cli.json;
    let core_mode: CoreMode = cli.core_mode.into();
    let threads = cli.threads;
    let cancel = CancelToken::new();

    match cli.command {
        Commands::A {
            archive,
            inputs,
            preset,
            codec,
            level,
            dict_mb,
            block_mb,
            smart_store,
            solid_cluster,
            password,
            encrypt_headers,
            comment,
            split,
            recovery,
            update,
            privacy,
            delete_sources,
            exclude,
            gitignore,
            template,
            no_zip_parallel,
            zstd_dict,
            zstd_dict_size_kb,
            tar_hardlink_dedup,
            rule,
        } => archive::compress(
            archive,
            inputs,
            preset,
            codec,
            level,
            dict_mb,
            block_mb,
            smart_store,
            solid_cluster,
            password,
            encrypt_headers,
            comment,
            split,
            recovery,
            update,
            privacy,
            delete_sources,
            exclude,
            gitignore,
            template,
            no_zip_parallel,
            zstd_dict,
            zstd_dict_size_kb,
            tar_hardlink_dedup,
            rule,
            threads,
            core_mode,
            json_mode,
            &cancel,
        )?,

        Commands::X {
            archive,
            output,
            smart,
            overwrite,
            conflict,
            password,
            no_vault,
            encoding,
            fault_policy,
            only,
            max_ratio,
            no_motw,
            defender_scan,
            amsi_scan,
            block_rtlo,
            no_block_rtlo,
            no_defender,
            msi_features,
            msi_exclude_features,
            msi_no_feature_children,
            msi_patch,
            msi_transforms,
            msi_base,
        } => archive::extract(
            archive,
            output,
            smart,
            overwrite,
            conflict,
            password,
            no_vault,
            encoding,
            fault_policy,
            only,
            max_ratio,
            no_motw,
            defender_scan,
            amsi_scan,
            block_rtlo,
            no_block_rtlo,
            no_defender,
            msi_features,
            msi_exclude_features,
            msi_no_feature_children,
            msi_patch,
            msi_transforms,
            msi_base,
            threads,
            core_mode,
            json_mode,
            &cancel,
        )?,

        Commands::L {
            archive,
            encoding,
            password,
            filter,
            no_vault,
        } => inspect::list(archive, encoding, password, filter, no_vault, json_mode)?,

        Commands::T {
            archive,
            password,
            encoding,
        } => inspect::test(
            archive, password, encoding, threads, core_mode, json_mode, &cancel,
        )?,

        Commands::D {
            archive,
            entries,
            password,
        } => archive::delete(archive, entries, password, json_mode, &cancel)?,

        Commands::Hash {
            paths,
            export,
            algo,
            verify,
        } => hash::run(paths, export, algo, verify, json_mode, &cancel)?,

        Commands::Repair {
            archive,
            output,
            encoding,
        } => par2::repair(archive, output, encoding, json_mode, &cancel)?,

        Commands::Diff {
            base,
            target,
            base_password,
            target_password,
            no_vault,
            encoding,
            include_identical,
        } => diff::run_diff(
            base,
            target,
            base_password,
            target_password,
            no_vault,
            encoding,
            include_identical,
            json_mode,
        )?,

        Commands::Patch {
            base,
            target,
            output,
            base_password,
            target_password,
            no_vault,
            preset,
            codec,
            level,
            password,
            encrypt_headers,
        } => diff::run_patch(
            base,
            target,
            output,
            base_password,
            target_password,
            no_vault,
            preset,
            codec,
            level,
            password,
            encrypt_headers,
            threads,
            core_mode,
            json_mode,
            &cancel,
        )?,

        Commands::Convert {
            input,
            output,
            password,
            no_vault,
            preset,
            codec,
            level,
            out_password,
            encrypt_headers,
            split,
            recovery,
            delete_source,
        } => archive::convert(
            input,
            output,
            password,
            no_vault,
            preset,
            codec,
            level,
            out_password,
            encrypt_headers,
            split,
            recovery,
            delete_source,
            threads,
            core_mode,
            json_mode,
            &cancel,
        )?,

        Commands::Split {
            file,
            size,
            remove_source,
        } => split::run_split(file, size, remove_source, json_mode)?,

        Commands::Join {
            first_volume,
            output,
        } => split::run_join(first_volume, output, json_mode)?,

        Commands::Par2 { action } => par2::run_par2_command(action, json_mode, &cancel)?,

        Commands::Sm2 { action } => sm2::run(action, json_mode, &cancel)?,

        Commands::Vault { action } => vault::run_vault(action, json_mode)?,

        Commands::Shell { action } => shell::run(action)?,

        Commands::Rn {
            archive,
            old_path,
            new_path,
            password,
            no_vault,
        } => archive::rename(
            archive, old_path, new_path, password, no_vault, threads, core_mode, json_mode, &cancel,
        )?,

        Commands::BatchCompress {
            inputs,
            to,
            output,
            preset,
            exclude,
            gitignore,
            template,
            password,
        } => batch::compress(
            inputs, to, output, preset, exclude, gitignore, template, password, threads, core_mode,
            json_mode, &cancel,
        )?,

        Commands::BatchExtract {
            archives,
            output,
            conflict,
            password,
            no_vault,
            jobs,
        } => batch::extract(
            archives, output, conflict, password, no_vault, jobs, threads, core_mode, json_mode,
            &cancel,
        )?,

        Commands::BatchConvert {
            archives,
            to,
            output,
            preset,
            password,
            no_vault,
            jobs,
            keep_password,
            out_password,
            encoding,
        } => batch::convert(
            archives,
            to,
            output,
            preset,
            password,
            no_vault,
            jobs,
            keep_password,
            out_password,
            encoding,
            threads,
            core_mode,
            json_mode,
            &cancel,
        )?,

        Commands::Sfx {
            output,
            inputs,
            payload,
            extract_dir,
            run,
            hint,
            title,
            lang,
            stub,
            password,
            encrypt_headers,
            dry_run,
            preset,
            codec,
            level,
            dict_mb,
            block_mb,
            smart_store,
            solid_cluster,
            privacy,
            delete_sources,
            exclude,
            gitignore,
            no_zip_parallel,
            icon,
            company,
            product,
            description,
            copyright,
            file_version,
            product_version,
            sign_cert,
            sign_password,
            sign_thumbprint,
            timestamp_url,
            signtool,
        } => sfx::create(
            output,
            inputs,
            payload,
            extract_dir,
            run,
            hint,
            title,
            lang,
            stub,
            password,
            encrypt_headers,
            dry_run,
            preset,
            codec,
            level,
            dict_mb,
            block_mb,
            smart_store,
            solid_cluster,
            privacy,
            delete_sources,
            exclude,
            gitignore,
            no_zip_parallel,
            sfx::SfxPackageMeta {
                icon,
                company,
                product,
                description,
                copyright,
                file_version,
                product_version,
                sign_cert,
                sign_password,
                sign_thumbprint,
                timestamp_url,
                signtool,
            },
            threads,
            core_mode,
            json_mode,
            &cancel,
        )?,

        Commands::Comment {
            archive,
            text,
            clear,
        } => archive::comment(archive, text, clear, json_mode)?,

        Commands::Template { action } => template::run(action, json_mode)?,

        Commands::Sign { action } => sign::run(action, json_mode, &cancel)?,

        Commands::Analyze {
            inputs,
            exclude,
            gitignore,
            privacy,
            top,
            rules_only,
        } => analyze::analyze(
            inputs, exclude, gitignore, privacy, top, rules_only, json_mode,
        )?,

        Commands::Info => inspect::info(json_mode)?,

        Commands::Pw { action } => vault::run_pw(action, json_mode)?,

        Commands::Bench {
            small_files,
            formats,
            presets,
            levels,
            input,
            rounds,
            skip_extract,
            report,
        } => {
            run_builtin_benchmark(BenchOptions {
                small_files,
                formats,
                presets,
                levels,
                input,
                rounds,
                skip_extract,
                report_paths: report,
                threads,
                core_mode,
                json_mode,
            })?;
        }

        Commands::Mount {
            archive,
            drive,
            label,
            password,
            no_vault,
            encoding,
        } => mount::mount(
            archive, drive, label, password, no_vault, encoding, json_mode,
        )?,

        Commands::Unmount { target } => mount::unmount(target, json_mode)?,

        Commands::Mounts => mount::list(json_mode)?,

        Commands::UpdateManifest {
            version,
            notes,
            notes_file,
            channel,
            published_at,
            base_url,
            assets,
            asset_kinds,
            output,
        } => update_manifest::run(
            version,
            notes,
            notes_file,
            channel,
            published_at,
            base_url,
            assets,
            asset_kinds,
            output,
        )?,
    }

    Ok(())
}
