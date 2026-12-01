from django.test import TestCase, Client
from django.contrib.auth.models import User
from django.contrib.auth import authenticate
from django.utils import timezone

from taskManager.models import Project, Task, Notes, UserProfile


class AccessControlTests(TestCase):

    def setUp(self):
        self.owner = User.objects.create_user(
            username='test_owner',
            password='TestOwner123'
        )

        self.outsider = User.objects.create_user(
            username='test_outsider',
            password='TestOutsider123'
        )

        UserProfile.objects.create(user=self.owner)
        UserProfile.objects.create(user=self.outsider)

        self.project = Project.objects.create(
            title='Test project',
            text='Synthetic project',
            start_date=timezone.now()
        )

        self.project.users_assigned.add(self.owner)

        self.task = Task.objects.create(
            project=self.project,
            title='Test task',
            text='Synthetic task',
            start_date=timezone.now()
        )

        self.task.users_assigned.add(self.owner)

        self.note = Notes.objects.create(
            task=self.task,
            title='Test note',
            text='Synthetic note',
            user=self.owner.username
        )

        self.assertTrue(
            self.outsider.check_password('TestOutsider123')
        )

        authenticated = authenticate(
            username='test_outsider',
            password='TestOutsider123'
        )

        self.assertIsNotNone(authenticated)

        self.client = Client(enforce_csrf_checks=True)

        login_page = self.client.get('/taskManager/login/')
        self.assertEqual(login_page.status_code, 200)

        csrf_token = self.client.cookies['csrftoken'].value

        login_response = self.client.post(
            '/taskManager/login/',
            {
                'username': 'test_outsider',
                'password': 'TestOutsider123',
                'csrfmiddlewaretoken': csrf_token
            }
        )

        self.assertEqual(
            login_response.status_code,
            302,
            'Application login failed'
        )

        response = self.client.get(
            '/taskManager/dashboard/'
        )

        self.assertEqual(response.status_code, 200)

        self.assertTrue(
            response.wsgi_request.user.is_authenticated(),
            'Session authentication failed'
        )

        self.assertEqual(
            response.wsgi_request.user.pk,
            self.outsider.pk
        )

    def test_v01_group_access(self):
        response = self.client.get(
            '/taskManager/manage_groups/'
        )
        self.assertEqual(response.status_code, 403)

    def test_v02_project_access(self):
        response = self.client.get(
            '/taskManager/{}/edit_project/'.format(
                self.project.pk
            )
        )
        self.assertEqual(response.status_code, 403)

    def test_v03_task_access(self):
        response = self.client.get(
            '/taskManager/{}/task_edit/{}'.format(
                self.project.pk, self.task.pk
            )
        )
        self.assertEqual(response.status_code, 403)

    def test_v04_profile_access(self):
        response = self.client.get(
            '/taskManager/profile/{}'.format(
                self.owner.pk
            )
        )
        self.assertEqual(response.status_code, 403)

    def test_v05_note_access(self):
        response = self.client.get(
            '/taskManager/{}/{}/note_edit/{}'.format(
                self.project.pk,
                self.task.pk,
                self.note.pk
            )
        )
        self.assertEqual(response.status_code, 403)

    def test_v01_group_permissions(self):
        self.assertFalse(self.outsider.is_superuser)
        self.assertFalse(self.outsider.is_staff)
        self.assertFalse(
            self.outsider.has_perm('auth.change_group')
        )
        self.assertEqual(
            self.outsider.groups.count(), 0
        )

    def test_v02_project_membership(self):
        self.assertFalse(
            self.project.users_assigned.filter(
                pk=self.outsider.pk
            ).exists()
        )

    def test_v03_task_membership(self):
        self.assertFalse(
            self.task.users_assigned.filter(
                pk=self.outsider.pk
            ).exists()
        )

    def test_v04_profile_ownership(self):
        self.assertNotEqual(
            self.owner.pk,
            self.outsider.pk
        )

    def test_v05_note_ownership(self):
        self.assertNotEqual(
            self.note.user,
            self.outsider.username
        )

    def login_as(self, username, password):
        client = Client(enforce_csrf_checks=True)

        response = client.get('/taskManager/login/')
        self.assertEqual(response.status_code, 200)

        token = client.cookies['csrftoken'].value

        response = client.post(
            '/taskManager/login/',
            {
                'username': username,
                'password': password,
                'csrfmiddlewaretoken': token
            }
        )

        self.assertEqual(response.status_code, 302)

        response = client.get('/taskManager/dashboard/')
        self.assertEqual(response.status_code, 200)
        self.assertTrue(
            response.wsgi_request.user.is_authenticated()
        )
        self.assertEqual(
            response.wsgi_request.user.username,
            username
        )

        return client

    def test_owner_project_access(self):
        client = self.login_as(
            'test_owner', 'TestOwner123'
        )
        response = client.get(
            '/taskManager/{}/edit_project/'.format(
                self.project.pk
            )
        )
        self.assertEqual(response.status_code, 200)

    def test_owner_task_access(self):
        client = self.login_as(
            'test_owner', 'TestOwner123'
        )
        response = client.get(
            '/taskManager/{}/task_edit/{}'.format(
                self.project.pk, self.task.pk
            )
        )
        self.assertEqual(response.status_code, 200)

    def test_owner_profile_access(self):
        client = self.login_as(
            'test_owner', 'TestOwner123'
        )
        response = client.get(
            '/taskManager/profile/{}'.format(
                self.owner.pk
            )
        )
        self.assertEqual(response.status_code, 200)

    def test_owner_note_access(self):
        client = self.login_as(
            'test_owner', 'TestOwner123'
        )
        response = client.get(
            '/taskManager/{}/{}/note_edit/{}'.format(
                self.project.pk,
                self.task.pk,
                self.note.pk
            )
        )
        self.assertEqual(response.status_code, 200)

    def test_admin_group_access(self):
        admin = User.objects.create_superuser(
            username='test_admin',
            email='admin@example.test',
            password='TestAdmin123'
        )

        UserProfile.objects.create(user=admin)

        client = self.login_as(
            'test_admin', 'TestAdmin123'
        )

        response = client.get(
            '/taskManager/manage_groups/'
        )
        self.assertEqual(response.status_code, 200)

    def test_anonymous_access(self):
        client = Client()

        urls = [
            '/taskManager/manage_groups/',
            '/taskManager/{}/edit_project/'.format(
                self.project.pk
            ),
            '/taskManager/{}/task_edit/{}'.format(
                self.project.pk, self.task.pk
            ),
            '/taskManager/profile/{}'.format(
                self.owner.pk
            ),
            '/taskManager/{}/{}/note_edit/{}'.format(
                self.project.pk,
                self.task.pk,
                self.note.pk
            )
        ]

        for url in urls:
            response = client.get(url)
            self.assertEqual(response.status_code, 302)
            from urllib.parse import urlparse

            location = urlparse(response['Location'])

            self.assertEqual(
                location.path,
                '/taskManager/login/',
                'Unexpected redirect: ' + response['Location']
            )

    def test_profile_csrf_protection(self):
        client = self.login_as(
            'test_owner', 'TestOwner123'
        )

        response = client.post(
            '/taskManager/profile/{}'.format(
                self.owner.pk
            ),
            {'first_name': 'Changed'}
        )

        self.assertEqual(response.status_code, 403)

        owner = User.objects.get(pk=self.owner.pk)
        self.assertEqual(owner.first_name, '')

    def test_policy_project_manager(self):
        from django.contrib.auth.models import Group
        from taskManager.access_control import can_edit_task

        group = Group.objects.create(name='project_managers')
        self.outsider.groups.add(group)

        self.assertFalse(
            can_edit_task(self.outsider, self.task)
        )

        self.project.users_assigned.add(self.outsider)

        self.assertTrue(
            can_edit_task(self.outsider, self.task)
        )

    def test_policy_admin_role(self):
        from django.contrib.auth.models import Group
        from taskManager.access_control import (
            can_manage_groups,
            can_edit_project,
            can_edit_task,
            can_edit_profile,
            can_edit_note
        )

        group = Group.objects.create(name='admin_g')
        self.outsider.groups.add(group)

        self.assertTrue(can_manage_groups(self.outsider))
        self.assertTrue(can_edit_project(self.outsider, self.project))
        self.assertTrue(can_edit_task(self.outsider, self.task))
        self.assertTrue(can_edit_profile(self.outsider, self.owner))
        self.assertTrue(can_edit_note(self.outsider, self.note))

    def test_policy_unassigned_user(self):
        from taskManager.access_control import (
            can_manage_groups,
            can_edit_project,
            can_edit_task,
            can_edit_profile,
            can_edit_note
        )

        self.assertFalse(can_manage_groups(self.outsider))
        self.assertFalse(can_edit_project(self.outsider, self.project))
        self.assertFalse(can_edit_task(self.outsider, self.task))
        self.assertFalse(can_edit_profile(self.outsider, self.owner))
        self.assertFalse(can_edit_note(self.outsider, self.note))

    def assert_post_denied(self, url, data):
        token = self.client.cookies['csrftoken'].value

        response = self.client.post(
            url,
            data,
            HTTP_X_CSRFTOKEN=token
        )

        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.content, b'Access denied')

    def test_post_group_denied(self):
        self.assert_post_denied(
            '/taskManager/manage_groups/',
            {}
        )

        self.assertEqual(
            self.outsider.groups.count(), 0
        )

    def test_post_project_denied(self):
        self.assert_post_denied(
            '/taskManager/{}/edit_project/'.format(
                self.project.pk
            ),
            {'title': 'Changed project'}
        )

        self.project.refresh_from_db()

        self.assertEqual(
            self.project.title, 'Test project'
        )

    def test_post_task_denied(self):
        self.assert_post_denied(
            '/taskManager/{}/task_edit/{}'.format(
                self.project.pk, self.task.pk
            ),
            {'task_title': 'Changed task'}
        )

        self.task.refresh_from_db()

        self.assertEqual(
            self.task.title, 'Test task'
        )

    def test_post_profile_denied(self):
        self.assert_post_denied(
            '/taskManager/profile/{}'.format(
                self.owner.pk
            ),
            {'first_name': 'Changed'}
        )

        self.owner.refresh_from_db()

        self.assertEqual(self.owner.first_name, '')

    def test_post_note_denied(self):
        self.assert_post_denied(
            '/taskManager/{}/{}/note_edit/{}'.format(
                self.project.pk,
                self.task.pk,
                self.note.pk
            ),
            {'note_title': 'Changed note'}
        )

        self.note.refresh_from_db()

        self.assertEqual(
            self.note.title, 'Test note'
        )
