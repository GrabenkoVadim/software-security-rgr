def is_admin(user):
    return user.is_authenticated() and (
        user.is_superuser or
        user.groups.filter(name='admin_g').exists()
    )


def can_manage_groups(user):
    return is_admin(user)


def can_edit_project(user, project):
    return user.is_authenticated() and (
        is_admin(user) or
        project.users_assigned.filter(pk=user.pk).exists()
    )


def can_edit_task(user, task):
    if not user.is_authenticated():
        return False

    if is_admin(user):
        return True

    if task.users_assigned.filter(pk=user.pk).exists():
        return True

    return (
        user.groups.filter(name='project_managers').exists()
        and task.project.users_assigned.filter(
            pk=user.pk
        ).exists()
    )


def can_edit_profile(user, target_user):
    return user.is_authenticated() and (
        is_admin(user) or user.pk == target_user.pk
    )


def can_edit_note(user, note):
    if not user.is_authenticated():
        return False

    if is_admin(user):
        return True

    return (
        note.user == user.username
        and can_edit_task(user, note.task)
    )
